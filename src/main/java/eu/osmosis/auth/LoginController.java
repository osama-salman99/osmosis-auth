package eu.osmosis.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * The whole service: show a login form, verify the password once, mint the shared osmosis_sso cookie
 * on .example.test, and bounce back to wherever the user was headed.
 */
@Controller
public class LoginController {

    private static final Logger log = LoggerFactory.getLogger(LoginController.class);
    private static final String DEFAULT_NEXT = "https://example.test/";

    // A modest pause on every failed attempt: slows scripted brute-force without annoying a real
    // user who fat-fingers their password once.
    private static final long FAILED_LOGIN_DELAY_MS = 500;

    private final String adminUsername;
    private final String adminPasswordHash;
    private final String ssoKey;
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
            LoginThrottle throttle) {
        this.adminUsername = adminUsername;
        this.adminPasswordHash = adminPasswordHash;
        this.ssoKey = ssoKey;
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

    @GetMapping("/")
    public String form(@RequestParam(required = false) String next,
                       @RequestParam(required = false) String error,
                       Model model) {
        model.addAttribute("next", safeNext(next));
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
        String dest = safeNext(next);
        // remoteAddr is a Cloudflare edge IP that rotates per request, so throttle on the real
        // visitor from CF-Connecting-IP — keying on the rotating proxy hop would never accumulate,
        // and could throttle unrelated users sharing an edge node.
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
            // visitor (CF-Connecting-IP); remoteAddr is only the Cloudflare edge hop.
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
        return "redirect:/?next=" + urlEncode(safeNext(next));
    }

    // Only ever redirect back to our own domain — an unchecked `next` is an open redirect.
    // Package-private so LoginControllerSafeNextTest can pin the bypasses it must reject.
    static String safeNext(String next) {
        if (next == null || next.isBlank()) return DEFAULT_NEXT;
        try {
            URI u = URI.create(next);
            String host = u.getHost();
            if ("https".equals(u.getScheme()) && host != null
                    && (host.equals("example.test") || host.endsWith(".example.test"))) {
                return next;
            }
        } catch (IllegalArgumentException ignored) {
            // fall through to the default
        }
        return DEFAULT_NEXT;
    }

    private static String setCookieHeader(String value, int maxAge, HttpServletRequest req) {
        String c = SsoCookie.NAME + "=" + value
                + "; Domain=" + SsoCookie.DOMAIN
                + "; Path=/; Max-Age=" + maxAge
                + "; HttpOnly; SameSite=Lax";
        return req.isSecure() ? c + "; Secure" : c;
    }

    // The real visitor. DNS is Cloudflare-proxied, so Cloudflare sets CF-Connecting-IP to the
    // actual client and overwrites any client-supplied value — present and unspoofable from
    // outside. Fall back to the first X-Forwarded-For hop, then the direct peer (a rotating
    // Cloudflare edge IP in practice), so the throttle degrades safely if the header ever changes.
    private static String clientIp(HttpServletRequest req) {
        String cf = req.getHeader("CF-Connecting-IP");
        if (cf != null && !cf.isBlank()) return cf.trim();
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
