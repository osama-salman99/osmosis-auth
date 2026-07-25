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

    private final String adminUsername;
    private final String adminPasswordHash;
    private final String ssoKey;
    private final BCryptPasswordEncoder encoder = new BCryptPasswordEncoder();

    public LoginController(
            @Value("${app.admin.username:}") String adminUsername,
            @Value("${app.admin.password-hash:}") String adminPasswordHash,
            @Value("${SSO_SIGNING_KEY:}") String ssoKey) {
        this.adminUsername = adminUsername;
        this.adminPasswordHash = adminPasswordHash;
        this.ssoKey = ssoKey;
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
                        HttpServletResponse response) {
        String dest = safeNext(next);
        boolean ok = !adminPasswordHash.isEmpty()
                && username.equals(adminUsername)
                && encoder.matches(password, adminPasswordHash);
        if (!ok) {
            // This is the fleet's single password and the endpoint is public, yet nothing
            // recorded failed attempts — so a brute-force was invisible. Log it (never the
            // password) so it can be noticed / fed to a fail2ban-style jail. remoteAddr is the
            // proxy hop; the real client is in X-Forwarded-For behind Caddy/Cloudflare.
            log.warn("Failed login attempt: username='{}' remoteAddr={} xff='{}'",
                    logSafe(username), request.getRemoteAddr(),
                    logSafe(request.getHeader("X-Forwarded-For")));
            return "redirect:/?error=1&next=" + urlEncode(dest);
        }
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
    private static String safeNext(String next) {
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
