package eu.osmosis.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.Locale;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * The whole service: show a login form, verify the password once, mint the shared osmosis_sso cookie
 * for every host under the domain (.example.test here), and bounce back to wherever the user was
 * headed.
 */
@Controller
public class LoginController {

    private static final Logger log = LoggerFactory.getLogger(LoginController.class);

    // A modest pause on every failed attempt: slows scripted brute-force without annoying a real
    // user who fat-fingers their password once.
    private static final long FAILED_LOGIN_DELAY_MS = 500;

    private final String adminUsername;
    private final String adminPasswordHash;
    private final String ssoKey;
    private final String domain;
    private final String homeUrl;
    private final String clientIpHeader;
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
    private final LoginThrottle throttle;
    // A valid throwaway hash we verify against when the username is unknown, so BCrypt runs on
    // every attempt and response timing no longer reveals whether a username exists. Its cost
    // matches the real hash so the two paths take the same time.
    private final String dummyHash;

    public LoginController(
            @Value("${app.admin.username:}") String adminUsername,
            @Value("${app.admin.password-hash:}") String adminPasswordHash,
            @Value("${SSO_SIGNING_KEY:}") String ssoKey,
            // The domain every service lives under (OSMOSIS_AUTH_DOMAIN): the cookie is shared by
            // all of its hosts, and only they are allowed as ?next.
            @Value("${osmosis.auth.domain:" + SsoCookie.DEFAULT_DOMAIN + "}") String domain,
            // Where a login with nowhere else to go lands (OSMOSIS_AUTH_HOME_URL); https://<domain>/
            // when unset.
            @Value("${osmosis.auth.home-url:}") String homeUrl,
            // The header that carries the visitor's real IP (OSMOSIS_AUTH_CLIENT_IP_HEADER) — see
            // clientIp() for why nothing is trusted by default.
            @Value("${osmosis.auth.client-ip-header:}") String clientIpHeader,
            LoginThrottle throttle) {
        this.adminUsername = adminUsername;
        this.adminPasswordHash = adminPasswordHash;
        this.ssoKey = ssoKey;
        this.domain = SsoCookie.siteDomain(domain);
        this.homeUrl = homeUrl == null ? "" : homeUrl.trim();
        this.clientIpHeader = clientIpHeader == null ? "" : clientIpHeader.trim();
        this.throttle = throttle;
        // Fail fast on a blank signing key. Without it every *correct* login reaches
        // SsoCookie.mint(), which throws on an empty HMAC key -> a cryptic HTTP 500
        // ("HMAC-SHA256 unavailable") on the one service the whole fleet's SSO depends on,
        // while valid() rejects all cookies anyway. Refusing to start turns that confusing
        // runtime lockout into an obvious boot-time config error.
        if (ssoKey == null || ssoKey.isBlank()) {
            throw new IllegalStateException("SSO_SIGNING_KEY is empty -- refusing to start; "
                    + "no osmosis_sso cookie can be signed or validated. Set it in the "
                    + "service EnvironmentFile.");
        }
        // A blank hash doesn't 500, but it silently rejects every login (no credential to
        // match) -- loudly log it so a misconfigured deploy is diagnosable, not a silent
        // "nobody can log in".
        if (adminPasswordHash.isBlank()) {
            log.error("app.admin.password-hash is empty -- every login will be rejected. "
                    + "Set the bcrypt hash or logins are disabled.");
        }
        int cost = adminPasswordHash.isEmpty() ? 10 : bcryptCost(adminPasswordHash);
        this.dummyHash = new BCryptPasswordEncoder(cost)
                .encode("no-such-account-" + java.util.UUID.randomUUID());
    }

    // The login page names where signing in will take you, but only for a host under this domain.
    @ModelAttribute("domain")
    public String domain() {
        return domain;
    }

    @GetMapping("/")
    public String form(@RequestParam(required = false) String next,
                       @RequestParam(required = false) String error,
                       Model model) {
        model.addAttribute("next", checkedNext(next));
        model.addAttribute("error", error != null);
        return "login";
    }

    @PostMapping("/login")
    public String login(@RequestParam String username,
                        @RequestParam String password,
                        @RequestParam(required = false) String next,
                        HttpServletRequest request,
                        HttpServletResponse response,
                        Model model) {
        String dest = checkedNext(next);
        // Throttle on the real visitor, not the proxy hop: here remoteAddr is a Cloudflare edge IP
        // that rotates per request, so keying on it would never accumulate, and could throttle
        // unrelated users sharing an edge node.
        String clientIp = clientIp(request);

        if (throttle.isBlocked(clientIp)) {
            log.warn("Throttled login attempt: clientIp={} remoteAddr={}",
                    logSafe(clientIp), request.getRemoteAddr());
            response.setStatus(429);
            model.addAttribute("next", dest);
            model.addAttribute("throttled", true);
            return "login";
        }

        // Always run a BCrypt comparison — against a throwaway hash when the username is unknown —
        // so response timing never reveals whether the username exists.
        boolean userMatch = !adminPasswordHash.isEmpty() && username.equals(adminUsername);
        boolean passwordMatch = encoder.matches(password, userMatch ? adminPasswordHash : dummyHash);
        boolean ok = userMatch && passwordMatch;
        if (!ok) {
            throttle.recordFailure(clientIp);
            // This is the fleet's single password and the endpoint is public, yet nothing
            // recorded failed attempts — so a brute-force was invisible. Log it (never the
            // password) so it can be noticed / fed to a fail2ban-style jail. clientIp is the real
            // visitor; remoteAddr is only the proxy hop in front of us.
            log.warn("Failed login attempt: username='{}' clientIp={} remoteAddr={}",
                    logSafe(username), logSafe(clientIp), request.getRemoteAddr());
            sleepQuietly(FAILED_LOGIN_DELAY_MS);
            return "redirect:/?error=1&next=" + urlEncode(dest);
        }
        throttle.reset(clientIp);
        long exp = Instant.now().getEpochSecond() + SsoCookie.MAX_AGE_SECONDS;
        response.addHeader("Set-Cookie", setCookieHeader(
                SsoCookie.mint(ssoKey, adminUsername, exp), SsoCookie.MAX_AGE_SECONDS, request));
        return "redirect:" + dest;
    }

    @GetMapping("/logout")
    public String logout(@RequestParam(required = false) String next,
                         HttpServletRequest request, HttpServletResponse response) {
        response.addHeader("Set-Cookie", setCookieHeader("", 0, request));
        return "redirect:/?next=" + urlEncode(checkedNext(next));
    }

    // safeNext for this service's own domain and home.
    private String checkedNext(String next) {
        return safeNext(next, domain, homeUrl);
    }

    /** {@link #safeNext(String, String, String)} for this fleet's own domain. */
    static String safeNext(String next) {
        return safeNext(next, SsoCookie.DEFAULT_DOMAIN, "");
    }

    // Only ever redirect back to our own domain — an unchecked `next` is an open redirect.
    // Package-private so LoginControllerSafeNextTest can pin the bypasses it must reject.
    static String safeNext(String next, String domain, String homeUrl) {
        String d = SsoCookie.siteDomain(domain);
        // A local setup (localhost, an IP) has no certificate, so plain http is allowed there — and
        // only there, and only for that exact host.
        boolean local = SsoCookie.isHostOnly(d);
        String fallback = (homeUrl == null || homeUrl.isBlank())
                ? (local ? "http://" : "https://") + d + "/" : homeUrl.trim();
        if (next == null || next.isBlank()) return fallback;
        try {
            URI u = URI.create(next);
            String host = u.getHost();
            boolean schemeOk = "https".equals(u.getScheme()) || (local && "http".equals(u.getScheme()));
            if (schemeOk && host != null) {
                String h = host.toLowerCase(Locale.ROOT);
                if (h.equals(d) || (!local && h.endsWith("." + d))) {
                    return next;
                }
            }
        } catch (IllegalArgumentException ignored) {
            // fall through to the default
        }
        return fallback;
    }

    private String setCookieHeader(String value, int maxAge, HttpServletRequest req) {
        String c = SsoCookie.NAME + "=" + value
                + SsoCookie.domainAttribute(domain)
                + "; Path=/; Max-Age=" + maxAge
                + "; HttpOnly; SameSite=Lax";
        return req.isSecure() ? c + "; Secure" : c;
    }

    // The real visitor, for the throttle. Only a header that the proxy in front always overwrites
    // can be believed: one it merely passes along says whatever the visitor typed, and a
    // brute-force would hand the throttle a fresh "IP" on every attempt. So which header to trust
    // is configuration — CF-Connecting-IP here, where DNS is Cloudflare-proxied and Cloudflare
    // overwrites it — and without one we fall back to the first X-Forwarded-For hop (which Caddy
    // resets itself), then the direct peer.
    String clientIp(HttpServletRequest req) {
        if (!clientIpHeader.isEmpty()) {
            String v = req.getHeader(clientIpHeader);
            if (v != null && !v.isBlank()) return v.trim();
        }
        String xff = req.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            int comma = xff.indexOf(',');
            return (comma > 0 ? xff.substring(0, comma) : xff).trim();
        }
        return req.getRemoteAddr();
    }

    // Cost factor embedded in a "$2a$10$..." BCrypt hash, so the dummy hash matches the real one.
    private static int bcryptCost(String hash) {
        try {
            String[] parts = hash.split("\\$");
            if (parts.length >= 3) return Integer.parseInt(parts[2]);
        } catch (RuntimeException ignored) {
            // fall through to the encoder default
        }
        return 10;
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    private static String urlEncode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    // Strip control chars (a CR/LF in a crafted username/header would forge log lines) and cap
    // length before anything user-supplied reaches the log.
    private static String logSafe(String s) {
        if (s == null) return "-";
        String t = s.replaceAll("\\p{Cntrl}", "");
        return t.length() > 80 ? t.substring(0, 80) + "…" : t;
    }
}
