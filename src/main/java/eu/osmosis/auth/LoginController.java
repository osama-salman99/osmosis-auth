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
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.CookieValue;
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
    // user who fat-fingers their password once. 500 ms unless osmosis.auth.failed-login-delay says
    // otherwise -- only the throttle tests change it, so ten wrong passwords don't cost 5 s each.
    private final long failedLoginDelayMs;

    private final String adminUsername;
    // Replaced in place when a sign-in moves it to a stronger setting (see upgradeHash).
    private volatile String adminPasswordHash;
    private final String ssoKey;
    private final String domain;
    private final String homeUrl;
    private final String clientIpHeader;
    private final String loginUrl;
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();
    private final LoginThrottle throttle;
    private final AccountThrottle accountThrottle;
    // A valid throwaway hash we verify against when the username is unknown, so BCrypt runs on
    // every attempt and response timing no longer reveals whether a username exists. Its cost
    // matches the real hash so the two paths take the same time.
    private volatile String dummyHash;
    // The bcrypt strength the stored hash is moved up to on a correct sign-in, and the settings
    // file it is saved in. No file: the hash is left as it is.
    private final int targetStrength;
    private final String hashFile;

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
            // This login page's own address (OSMOSIS_AUTH_LOGIN_URL), for /verify's redirect;
            // https://auth.<domain>/ when unset.
            @Value("${osmosis.auth.login-url:}") String loginUrl,
            @Value("${osmosis.auth.failed-login-delay:500ms}") java.time.Duration failedLoginDelay,
            // Each step up doubles the work per check: 12 is ~0.3 s on the VPS (10 is ~0.09 s).
            @Value("${osmosis.auth.bcrypt-strength:12}") int targetStrength,
            // The settings file holding ADMIN_PASSWORD_HASH (OSMOSIS_AUTH_PASSWORD_HASH_FILE).
            @Value("${osmosis.auth.password-hash-file:}") String hashFile,
            LoginThrottle throttle,
            AccountThrottle accountThrottle) {
        this.failedLoginDelayMs = failedLoginDelay.toMillis();
        this.adminUsername = adminUsername;
        this.adminPasswordHash = adminPasswordHash;
        this.ssoKey = ssoKey;
        this.domain = SsoCookie.siteDomain(domain);
        this.homeUrl = homeUrl == null ? "" : homeUrl.trim();
        this.clientIpHeader = clientIpHeader == null ? "" : clientIpHeader.trim();
        this.loginUrl = (loginUrl == null || loginUrl.isBlank())
                ? "https://auth." + this.domain + "/" : loginUrl.trim();
        this.throttle = throttle;
        this.accountThrottle = accountThrottle;
        this.targetStrength = targetStrength;
        this.hashFile = hashFile == null ? "" : hashFile.trim();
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
        this.dummyHash = dummyHashLike(adminPasswordHash);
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
                        @CookieValue(name = KnownDevice.NAME, required = false) String device,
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

        // A device that has signed in before is never held by the account-wide cap, so the real user
        // still gets in while someone spread over many addresses is guessing.
        long now = Instant.now().getEpochSecond();
        boolean knownDevice = KnownDevice.valid(ssoKey, device, now);
        if (!knownDevice && accountThrottle.isBlocked()) {
            log.warn("Account-wide cap: login from a new device held: clientIp={} remoteAddr={}",
                    logSafe(clientIp), request.getRemoteAddr());
            response.setStatus(429);
            model.addAttribute("next", dest);
            model.addAttribute("accountPaused", true);
            return "login";
        }

        // Always run a BCrypt comparison — against a throwaway hash when the username is unknown —
        // so response timing never reveals whether the username exists.
        boolean userMatch = !adminPasswordHash.isEmpty() && username.equals(adminUsername);
        boolean passwordMatch = encoder.matches(password, userMatch ? adminPasswordHash : dummyHash);
        boolean ok = userMatch && passwordMatch;
        if (!ok) {
            throttle.recordFailure(clientIp);
            if (!knownDevice) accountThrottle.recordFailure();
            // This is the fleet's single password and the endpoint is public, yet nothing
            // recorded failed attempts — so a brute-force was invisible. Log it (never the
            // password) so it can be noticed / fed to a fail2ban-style jail. clientIp is the real
            // visitor; remoteAddr is only the proxy hop in front of us.
            log.warn("Failed login attempt: username='{}' clientIp={} remoteAddr={} knownDevice={}",
                    logSafe(username), logSafe(clientIp), request.getRemoteAddr(), knownDevice);
            sleepQuietly(failedLoginDelayMs);
            return "redirect:/?error=1&next=" + urlEncode(dest);
        }
        throttle.reset(clientIp);
        accountThrottle.reset();
        upgradeHash(password);
        long exp = now + SsoCookie.MAX_AGE_SECONDS;
        response.addHeader("Set-Cookie", setCookieHeader(
                SsoCookie.mint(ssoKey, adminUsername, exp), SsoCookie.MAX_AGE_SECONDS, request));
        response.addHeader("Set-Cookie", deviceCookieHeader(
                KnownDevice.mint(ssoKey, now + KnownDevice.MAX_AGE_SECONDS), request));
        return "redirect:" + dest;
    }

    @GetMapping("/logout")
    public String logout(@RequestParam(required = false) String next,
                         HttpServletRequest request, HttpServletResponse response) {
        response.addHeader("Set-Cookie", setCookieHeader("", 0, request));
        return "redirect:/?next=" + urlEncode(checkedNext(next));
    }

    /**
     * For a site with no app of its own to check the cookie (the static notes.example.test): Caddy's
     * forward_auth asks this before serving each request. 204 lets the request through; anything
     * else Caddy hands straight to the browser — here a redirect to the login page that returns to
     * the page asked for. Caddy forwards that page as X-Forwarded-Host (which the forwarded-header
     * handling turns into this request's host) plus X-Forwarded-Uri.
     */
    @GetMapping("/verify")
    public ResponseEntity<Void> verify(@CookieValue(name = SsoCookie.NAME, required = false) String cookie,
                                       HttpServletRequest request) {
        if (SsoCookie.valid(ssoKey, cookie, Instant.now().getEpochSecond())) {
            return ResponseEntity.noContent().build();
        }
        String uri = request.getHeader("X-Forwarded-Uri");
        if (uri == null || !uri.startsWith("/") || uri.startsWith("//")) uri = "/";
        String page = request.getScheme() + "://" + request.getServerName() + uri;
        return ResponseEntity.status(HttpStatus.FOUND)
                .header(HttpHeaders.LOCATION, loginUrl + "?next=" + urlEncode(checkedNext(page)))
                .header(HttpHeaders.CACHE_CONTROL, "no-store")
                .build();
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

    // Host-only (no Domain): only this login page ever needs to read it.
    private static String deviceCookieHeader(String value, HttpServletRequest req) {
        String c = KnownDevice.NAME + "=" + value + "; Path=/; Max-Age=" + KnownDevice.MAX_AGE_SECONDS
                + "; HttpOnly; SameSite=Strict";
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

    // A throwaway hash at the same strength as the real one, so both paths take the same time.
    private static String dummyHashLike(String realHash) {
        int cost = realHash.isEmpty() ? 10 : PasswordHashUpgrade.strength(realHash);
        return new BCryptPasswordEncoder(cost).encode("no-such-account-" + java.util.UUID.randomUUID());
    }

    // Called only after the password was checked. Saves first and switches after, so a failed
    // save leaves everything as it was; the next correct sign-in simply tries again.
    private synchronized void upgradeHash(String password) {
        if (hashFile.isEmpty() || PasswordHashUpgrade.strength(adminPasswordHash) >= targetStrength) return;
        String stronger = new BCryptPasswordEncoder(targetStrength).encode(password);
        if (!encoder.matches(password, stronger)) return;
        try {
            if (!PasswordHashUpgrade.save(java.nio.file.Path.of(hashFile), stronger)) {
                log.warn("No ADMIN_PASSWORD_HASH line in {}; the password hash was not strengthened", hashFile);
                return;
            }
        } catch (java.io.IOException | RuntimeException e) {
            log.warn("Could not save the strengthened password hash to {}: {}", hashFile, e.toString());
            return;
        }
        adminPasswordHash = stronger;
        dummyHash = dummyHashLike(stronger);
        log.info("Password hash strengthened to bcrypt strength {} and saved to {}", targetStrength, hashFile);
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
