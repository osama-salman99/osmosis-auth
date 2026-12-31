package eu.osmosis.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.net.URI;
import java.net.URLEncoder;
import java.nio.charset.StandardCharsets;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.CrossOrigin;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestMethod;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.servlet.ModelAndView;

/**
 * The login page: show a form, check the password, mint the shared osmosis_sso cookie for every
 * host under the domain (.example.org, say), and bounce back to wherever the person was headed.
 *
 * <p>The owner (from the environment) gets the v1 cookie every service has always accepted, and
 * signs in with the user database down. Everyone else is a row in that database, gets a v2 cookie,
 * and only once the owner has given them a role that reaches where they are going.
 */
@Controller
public class LoginController {

    private static final Logger log = LoggerFactory.getLogger(LoginController.class);

    /** What /verify (Caddy's forward_auth, in front of Coder) requires. */
    static final String VERIFY_PRIVILEGE = "coder:*";

    // A modest pause on every failed attempt: slows scripted brute-force without annoying a real
    // user who fat-fingers their password once. 500 ms unless osmosis.auth.failed-login-delay says
    // otherwise -- only the throttle tests change it, so ten wrong passwords don't cost 5 s each.
    private final long failedLoginDelayMs;

    private final String adminUsername;
    // Replaced in place when a sign-in moves it to Argon2id (see upgradeOwnerHash).
    private volatile String adminPasswordHash;
    private final String ssoKey;
    private final Site site;
    private final Passwords passwords;
    private final UserStore store;
    private final Access access;
    private final ClientIp clientIp;
    private final LoginThrottle throttle;
    private final AccountThrottle accountThrottle;
    // The settings file the owner's hash is saved back to once it is upgraded. No file: the hash
    // is left as it is.
    private final String hashFile;

    public LoginController(
            @Value("${app.admin.username:}") String adminUsername,
            @Value("${app.admin.password-hash:}") String adminPasswordHash,
            @Value("${SSO_SIGNING_KEY:}") String ssoKey,
            @Value("${osmosis.auth.failed-login-delay:500ms}") java.time.Duration failedLoginDelay,
            // The settings file holding ADMIN_PASSWORD_HASH (OSMOSIS_AUTH_PASSWORD_HASH_FILE).
            @Value("${osmosis.auth.password-hash-file:}") String hashFile,
            Site site,
            Passwords passwords,
            UserStore store,
            Access access,
            ClientIp clientIp,
            LoginThrottle throttle,
            AccountThrottle accountThrottle) {
        this.failedLoginDelayMs = failedLoginDelay.toMillis();
        this.adminUsername = adminUsername;
        this.adminPasswordHash = adminPasswordHash == null ? "" : adminPasswordHash.trim();
        this.ssoKey = ssoKey;
        this.site = site;
        this.passwords = passwords;
        this.store = store;
        this.access = access;
        this.clientIp = clientIp;
        this.throttle = throttle;
        this.accountThrottle = accountThrottle;
        this.hashFile = hashFile == null ? "" : hashFile.trim();
        // Fail fast on a blank signing key. Without it every *correct* login reaches
        // SsoCookie.mint(), which throws on an empty HMAC key -> a cryptic HTTP 500
        // ("HMAC-SHA256 unavailable") on the one service the whole fleet's SSO depends on,
        // while validate() rejects all cookies anyway. Refusing to start turns that confusing
        // runtime lockout into an obvious boot-time config error.
        if (ssoKey == null || ssoKey.isBlank()) {
            throw new IllegalStateException("SSO_SIGNING_KEY is empty -- refusing to start; "
                    + "no osmosis_sso cookie can be signed or validated. Set it in the "
                    + "service EnvironmentFile.");
        }
        // A blank hash doesn't 500, but it silently rejects every owner login (no credential to
        // match) -- loudly log it so a misconfigured deploy is diagnosable.
        if (this.adminPasswordHash.isEmpty()) {
            log.error("app.admin.password-hash is empty -- the owner cannot sign in. "
                    + "Set an Argon2id or bcrypt hash or owner logins are disabled.");
        }
    }

    // Where the notice pages load this service's own look from: absolute, because /verify shows
    // them on other hosts too.
    @ModelAttribute("assets")
    public String assets() {
        return site.loginUrl();
    }

    // The app a sign-in is on its way to, by the name people know it by ("Continuing to Home
    // Control"); null for the bare domain and this page, which need no explaining.
    @ModelAttribute("goingTo")
    public String goingTo(@RequestParam(required = false) String next) {
        String required = site.requiredFor(site.checkedNext(next));
        return required == null ? null : Site.appName(required);
    }

    // The logo the sign-in page leads with: the favicon of the app it is on its way to (the
    // launcher's for the bare domain). Only hosts safeNext lets through ever get here.
    @ModelAttribute("goingToIcon")
    public String goingToIcon(@RequestParam(required = false) String next) {
        try {
            URI dest = URI.create(site.checkedNext(next));
            if (dest.getScheme() == null || dest.getHost() == null) return null;
            return dest.getScheme() + "://" + dest.getHost() + (dest.getPort() < 0 ? "" : ":" + dest.getPort())
                    + "/favicon.svg";
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    // The same logo as Health keeps it, in the look the page asks for (Site.iconCopy); null when there is no copy.
    @ModelAttribute("goingToCopy")
    public String goingToCopy(@RequestParam(required = false) String next) {
        return site.iconCopy(site.checkedNext(next));
    }

    @GetMapping("/")
    public String form(@RequestParam(required = false) String next,
                       @RequestParam(required = false) String error,
                       @CookieValue(name = KnownDevice.NAME, required = false) String device,
                       @CookieValue(name = KnownDevice.USER_NAME, required = false) String userDevice,
                       Model model) {
        model.addAttribute("next", site.checkedNext(next));
        model.addAttribute("error", error != null);
        model.addAttribute("username", rememberedName(device, userDevice));
        return "login";
    }

    // The name this device signed in with before, read from its own signed "known device" mark, so
    // the form never shows anyone a name they did not type here themselves (it used to say the
    // owner's to every visitor). The owner's mark wins when a device holds both.
    private String rememberedName(String device, String userDevice) {
        long now = Instant.now().getEpochSecond();
        if (KnownDevice.valid(ssoKey, device, now)) return adminUsername;
        return KnownDevice.userOf(ssoKey, userDevice, now);
    }

    // The form posts to /login, so that address ends up in history, bookmarks and typed links;
    // opened directly it shows the form, where it is going kept, instead of an error page.
    @GetMapping("/login")
    public String loginByAddress(@RequestParam(required = false) String next) {
        String dest = site.checkedNext(next);
        return "redirect:/" + (next == null ? "" : "?next=" + java.net.URLEncoder.encode(dest, java.nio.charset.StandardCharsets.UTF_8));
    }

    @PostMapping("/login")
    public String login(@RequestParam String username,
                        @RequestParam String password,
                        @RequestParam(required = false) String next,
                        @CookieValue(name = KnownDevice.NAME, required = false) String device,
                        @CookieValue(name = KnownDevice.USER_NAME, required = false) String userDevice,
                        HttpServletRequest request,
                        HttpServletResponse response,
                        Model model) {
        String dest = site.checkedNext(next);
        model.addAttribute("next", dest);
        // A form shown again (a pause, a busy moment) keeps the name that was typed.
        model.addAttribute("username", username.length() <= 64 ? username : null);
        // Only the login page may send this form. A sign-in forged from another site could put the
        // visitor's browser into someone else's account, or guess passwords from the visitor's
        // address, so it is refused before anything is checked or counted. A request with neither
        // header is no browser and goes on as before.
        if (fromAnotherSite(request)) {
            log.warn("Sign-in from another site refused: clientIp={}", logSafe(clientIp.of(request)));
            response.setStatus(403);
            model.addAttribute("error", true);
            return "login";
        }
        // Throttle on the real visitor, not the proxy hop: here remoteAddr is a Cloudflare edge IP
        // that rotates per request, so keying on it would never accumulate, and could throttle
        // unrelated users sharing an edge node.
        String ip = clientIp.of(request);
        String visitor = clientIp.counted(request);

        // Counted before the password is checked, and taken back below when it was right or never checked.
        if (!throttle.tryTake(visitor)) {
            log.warn("Throttled login attempt: clientIp={} remoteAddr={}", logSafe(ip), request.getRemoteAddr());
            response.setStatus(429);
            model.addAttribute("throttled", true);
            return "login";
        }

        // The owner is the exact configured name, as it always was; anything else is looked up
        // lower-case in the user database.
        long now = Instant.now().getEpochSecond();
        boolean ownerAttempt = username.equals(adminUsername);
        String name = ownerAttempt ? adminUsername : UserNames.normalize(username);
        // The owner's name in another spelling never signs in, but counts as a try at the owner: with a count of
        // its own it would go on answering "wrong" where any other name says "paused", and so give the name away.
        boolean ownersName = ownerAttempt || name.equals(UserNames.normalize(adminUsername));
        String accountKey = AccountThrottle.key(ownersName, name);
        // A device that has signed in to this account before is never held by its cap, so its
        // person still gets in while someone spread over many addresses is guessing.
        boolean knownDevice = ownersName
                ? KnownDevice.valid(ssoKey, device, now)
                : KnownDevice.validFor(ssoKey, userDevice, name, now);
        if (!knownDevice && !accountThrottle.tryTake(accountKey)) {
            throttle.giveBack(visitor);
            log.warn("Account cap: login from a new device held: clientIp={} remoteAddr={}",
                    logSafe(ip), request.getRemoteAddr());
            response.setStatus(429);
            model.addAttribute("accountPaused", true);
            return "login";
        }

        // Every attempt pays one full password check -- against a throwaway hash when the name has
        // no account -- so timing never reveals which names exist.
        UserStore.User row = null;
        boolean ok;
        try {
            if (ownerAttempt) {
                ok = passwords.matches(password, adminPasswordHash);
            } else if (!UserNames.wellFormed(name) || name.equals(adminUsername)) {
                passwords.burn(password);
                ok = false;
            } else {
                Optional<UserStore.User> u = store.find(name);
                if (u.isEmpty()) {
                    passwords.burn(password);
                    ok = false;
                } else {
                    row = u.get();
                    ok = passwords.matches(password, row.passwordHash());
                }
            }
        } catch (Passwords.Busy e) {
            throttle.giveBack(visitor);
            if (!knownDevice) accountThrottle.giveBack(accountKey);
            log.warn("Login turned away: password checks busy: clientIp={}", logSafe(ip));
            response.setStatus(503);
            model.addAttribute("busy", true);
            return "login";
        } catch (UserStore.Unavailable e) {
            throttle.giveBack(visitor);
            if (!knownDevice) accountThrottle.giveBack(accountKey);
            response.setStatus(503);
            model.addAttribute("unavailable", true);
            return "login";
        }

        // The right password for an account the owner has not let in (yet, or any more) gets the very answer a
        // wrong one gets, count and pause included: otherwise signing up and then signing in would tell anyone
        // whether a name was free. It also never clears a count, or an account anyone can make for themselves
        // would keep their address from ever being paused.
        boolean notLetIn = ok && row != null && Access.effectiveRoles(row).isEmpty();
        if (!ok || notLetIn) {
            // The endpoint is public: log failed attempts so a brute-force can be noticed, but never
            // what was typed -- a password typed into the name field would land in the journal. Only a
            // hint of which account it was for: the owner, a real account (its first two letters), or none.
            // clientIp is the real visitor; remoteAddr only the proxy hop.
            log.warn("Failed login attempt{}: account={} clientIp={} remoteAddr={} knownDevice={}",
                    notLetIn ? " (right password, not let in)" : "",
                    ownerAttempt ? "owner" : row != null ? accountHint(row.username()) : "unknown",
                    logSafe(ip), request.getRemoteAddr(), knownDevice);
            sleepQuietly(failedLoginDelayMs);
            return "redirect:/?error=1&next=" + urlEncode(dest);
        }
        throttle.reset(visitor);
        accountThrottle.reset(accountKey);

        if (ownerAttempt) {
            upgradeOwnerHash(password);
            long exp = now + SsoCookie.MAX_AGE_SECONDS;
            String fresh = SsoCookie.mint(ssoKey, adminUsername, exp);
            // Signed out and back in within the same second: the same cookie again would be refused.
            while (access.signedOut(fresh)) fresh = SsoCookie.mint(ssoKey, adminUsername, ++exp);
            response.addHeader("Set-Cookie", setCookieHeader(fresh, SsoCookie.MAX_AGE_SECONDS, request));
            response.addHeader("Set-Cookie", deviceCookieHeader(KnownDevice.NAME,
                    KnownDevice.mint(ssoKey, now + KnownDevice.MAX_AGE_SECONDS), request));
            noteSignIn(adminUsername, ip);
            return "redirect:" + dest;
        }

        upgradeUserHash(row, password);
        List<String> roles = Access.activeRoles(row, now);
        if (roles.isEmpty()) {
            // Right password, but they were let in for a while that is over: no cookie.
            model.addAttribute("kind", "ended");
            return "notice";
        }
        String required = site.requiredFor(dest);
        if (required != null && !Roles.has(Roles.privileges(roles), required)) {
            response.setStatus(403);
            noAccess(model, required, dest);
            return "notice";
        }
        // Issued strictly after the last "sign out everywhere", even within the same second.
        long iat = Math.max(now, row.sessionsValidAfter() + 1);
        long exp = iat + SsoCookie.MAX_AGE_SECONDS;
        String fresh = SsoCookie.mintUser(ssoKey, name, exp);
        while (access.signedOut(fresh)) fresh = SsoCookie.mintUser(ssoKey, name, ++exp);
        response.addHeader("Set-Cookie", setCookieHeader(fresh, SsoCookie.MAX_AGE_SECONDS, request));
        response.addHeader("Set-Cookie", deviceCookieHeader(KnownDevice.USER_NAME,
                KnownDevice.mintFor(ssoKey, name, now + KnownDevice.MAX_AGE_SECONDS), request));
        try {
            store.recordSignIn(name, now);
        } catch (UserStore.Unavailable e) {
            // The sign-in stands; only the "last signed in" time is missed.
        }
        noteSignIn(name, ip);
        return "redirect:" + dest;
    }

    /**
     * Signing out: the cookie stops working on the server too (every app asks here who a cookie is), then
     * the browser forgets it. A copy of the cookie kept anywhere else is worth nothing from now on.
     *
     * <p>A link signs out at once only when it was followed on one of our own sites. From anywhere else (another
     * site, a message, a typed address) it asks first, with a button only this page can press: a link someone
     * else made must not be able to end a sign-in.
     */
    @GetMapping("/logout")
    public String logoutLink(@RequestParam(required = false) String next,
                             @CookieValue(name = SsoCookie.NAME, required = false) String cookie,
                             HttpServletRequest request, HttpServletResponse response, Model model) {
        if (access.identity(cookie) == null || followedOnOurSites(request)) {
            return signOut(next, cookie, request, response);
        }
        return askToSignOut(next, model);
    }

    @PostMapping("/logout")
    public String logout(@RequestParam(required = false) String next,
                         @CookieValue(name = SsoCookie.NAME, required = false) String cookie,
                         HttpServletRequest request, HttpServletResponse response, Model model) {
        if (fromAnotherSite(request)) {
            response.setStatus(403);
            return askToSignOut(next, model);
        }
        return signOut(next, cookie, request, response);
    }

    private String askToSignOut(String next, Model model) {
        model.addAttribute("kind", "signout");
        model.addAttribute("next", site.checkedNext(next));
        model.addAttribute("appsUrl", site.checkedNext(null));
        return "notice";
    }

    // A page opened from a page of ours: the browser says so itself, and no page can change what it says. A
    // picture or a script on a page of ours that points here (in a mail that is being read, say) opens no page.
    private static boolean followedOnOurSites(HttpServletRequest request) {
        String from = request.getHeader("Sec-Fetch-Site");
        return ("same-origin".equals(from) || "same-site".equals(from))
                && "navigate".equals(request.getHeader("Sec-Fetch-Mode"));
    }

    private String signOut(String next, String cookie, HttpServletRequest request, HttpServletResponse response) {
        access.signOut(cookie);
        response.addHeader("Set-Cookie", setCookieHeader("", 0, request));
        return "redirect:/?next=" + urlEncode(site.checkedNext(next));
    }

    /**
     * Who is signed in, for the other services (through Caddy's 127.0.0.1:8209 door, passing the
     * visitor's Cookie header) and for the landing page at the bare domain, the one other origin
     * allowed to read it from a browser.
     */
    @CrossOrigin(origins = "${osmosis.auth.landing-origin:https://${osmosis.auth.domain}}",
            allowCredentials = "true", methods = RequestMethod.GET, maxAge = 600)
    @GetMapping(value = "/api/me", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<Map<String, Object>> me(@CookieValue(name = SsoCookie.NAME, required = false) String cookie) {
        Access.Me me;
        try {
            me = access.resolve(cookie);
        } catch (UserStore.Unavailable e) {
            return ResponseEntity.status(503).header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .body(Map.of("error", "unavailable"));
        }
        Map<String, Object> body = new LinkedHashMap<>();
        if (me == null) {
            body.put("user", null);
            body.put("roles", List.of());
            body.put("privileges", List.of());
            return ResponseEntity.status(401).header(HttpHeaders.CACHE_CONTROL, "no-store").body(body);
        }
        body.put("id", me.id());
        body.put("user", me.user());
        body.put("owner", me.owner());
        body.put("roles", me.roles());
        body.put("privileges", me.privileges());
        return ResponseEntity.ok().header(HttpHeaders.CACHE_CONTROL, "no-store").body(body);
    }

    /**
     * For a site with no app of its own to check the cookie (Coder): Caddy's forward_auth asks this
     * before serving each request. 204 lets the request through; anything else Caddy hands straight
     * to the browser -- a redirect to the login page for nobody signed in, a "no access" page for
     * someone signed in without {@code coder:*}. Caddy forwards the page asked for as
     * X-Forwarded-Host (which the forwarded-header handling turns into this request's host) plus
     * X-Forwarded-Uri.
     */
    // A browser marks a form sent from this page as Sec-Fetch-Site: same-origin and gives this
    // page's Origin; one sent from anywhere else says so, or carries another Origin (or "null").
    private boolean fromAnotherSite(HttpServletRequest request) {
        String fetchSite = request.getHeader("Sec-Fetch-Site");
        if (fetchSite != null && !fetchSite.equals("same-origin")) return true;
        String origin = request.getHeader("Origin");
        if (origin == null) return false;
        URI login = URI.create(site.loginUrl());
        return !origin.equals(login.getScheme() + "://" + login.getRawAuthority()) && !origin.equals(ownOrigin(request));
    }

    private static String ownOrigin(HttpServletRequest r) {
        String scheme = r.getScheme();
        int port = r.getServerPort();
        boolean dflt = port < 0 || ("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80);
        return scheme + "://" + r.getServerName() + (dflt ? "" : ":" + port);
    }

    @GetMapping("/verify")
    public Object verify(@CookieValue(name = SsoCookie.NAME, required = false) String cookie,
                         HttpServletRequest request) {
        String uri = request.getHeader("X-Forwarded-Uri");
        if (uri == null || !uri.startsWith("/") || uri.startsWith("//")) uri = "/";
        String page = request.getScheme() + "://" + request.getServerName() + uri;

        SsoCookie.Identity id = access.identity(cookie);
        if (id != null && id.owner()) return ResponseEntity.noContent().build();
        Access.Me me = null;
        if (id != null) {
            try {
                me = access.resolve(cookie);
            } catch (UserStore.Unavailable e) {
                return ResponseEntity.status(503).header(HttpHeaders.CACHE_CONTROL, "no-store").build();
            }
        }
        if (me == null) {
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.LOCATION, site.loginUrl() + "?next=" + urlEncode(site.checkedNext(page)))
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .build();
        }
        if (Roles.has(me.privileges(), VERIFY_PRIVILEGE)) return ResponseEntity.noContent().build();
        return noAccessResponse(request, VERIFY_PRIVILEGE, page, site);
    }

    /** The "no access" answer of contract section 4: a page for a browser, JSON for anything else. */
    static Object noAccessResponse(HttpServletRequest request, String required, String page, Site site) {
        String accept = request.getHeader(HttpHeaders.ACCEPT);
        if (accept != null && accept.contains("text/html")) {
            ModelAndView mv = new ModelAndView("notice");
            mv.setStatus(HttpStatus.FORBIDDEN);
            mv.addObject("kind", "noaccess");
            mv.addObject("app", Site.appName(required));
            mv.addObject("signOutUrl", site.logoutUrl(page));
            mv.addObject("appsUrl", site.checkedNext(null));
            mv.addObject("assets", site.loginUrl());
            return mv;
        }
        return ResponseEntity.status(403).header(HttpHeaders.CACHE_CONTROL, "no-store")
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("error", "no access"));
    }

    private void noAccess(Model model, String required, String dest) {
        model.addAttribute("kind", "noaccess");
        model.addAttribute("app", Site.appName(required));
        model.addAttribute("signOutUrl", site.logoutUrl(dest));
        model.addAttribute("appsUrl", site.checkedNext(null));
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
            // A name in front of the host ("https://someone@our-site/") is never ours: no link of the
            // site has one, and it only serves to make an address read as something it is not.
            boolean named = u.getRawUserInfo() != null
                    || (u.getRawAuthority() != null && u.getRawAuthority().indexOf('@') >= 0);
            if (schemeOk && host != null && !named) {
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
        return SsoCookie.setCookieHeader(value, maxAge, site.domain(), req.isSecure());
    }

    // Host-only (no Domain): only this login page ever needs to read it.
    private static String deviceCookieHeader(String name, String value, HttpServletRequest req) {
        String c = name + "=" + value + "; Path=/; Max-Age=" + KnownDevice.MAX_AGE_SECONDS
                + "; HttpOnly; SameSite=Strict";
        return req.isSecure() ? c + "; Secure" : c;
    }

    // Called only after the password was checked. Saves first and switches after, so a failed
    // save leaves everything as it was; the next correct sign-in simply tries again.
    private synchronized void upgradeOwnerHash(String password) {
        if (hashFile.isEmpty() || !passwords.needsUpgrade(adminPasswordHash)) return;
        try {
            String upgraded = passwords.encode(password);
            if (!passwords.matches(password, upgraded)) return;
            if (!PasswordHashUpgrade.save(java.nio.file.Path.of(hashFile), upgraded)) {
                log.warn("No ADMIN_PASSWORD_HASH line in {}; the password hash was not upgraded", hashFile);
                return;
            }
            adminPasswordHash = upgraded;
            log.info("Owner password hash upgraded to Argon2id and saved to {}", hashFile);
        } catch (java.io.IOException | RuntimeException e) {
            log.warn("Could not save the upgraded password hash to {}: {}", hashFile, e.getClass().getSimpleName());
        }
    }

    private void upgradeUserHash(UserStore.User row, String password) {
        if (!passwords.needsUpgrade(row.passwordHash())) return;
        try {
            String upgraded = passwords.encode(password);
            store.replaceHash(row.username(), row.passwordHash(), upgraded);
            log.info("A user's password hash was upgraded to Argon2id");
        } catch (RuntimeException e) {
            // Busy or the database went away: the next correct sign-in tries again.
        }
    }

    private static void sleepQuietly(long millis) {
        try {
            Thread.sleep(millis);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
        }
    }

    static String urlEncode(String s) {
        return URLEncoder.encode(s, StandardCharsets.UTF_8);
    }

    // Strip control chars (a CR/LF in a crafted username/header would forge log lines) and cap
    // length before anything user-supplied reaches the log.
    /**
     * One line per sign-in that was given a cookie, so a later look at the journal can tell roughly where
     * each came from. Only a hint of who and where: never the whole name or address, never the password
     * or the cookie.
     */
    private static void noteSignIn(String account, String ip) {
        log.info("Signed in: account={} network={}", accountHint(account), network(ip));
    }

    /** The first two letters of an account name and a star. */
    static String accountHint(String name) {
        String t = name == null ? "" : name.replaceAll("[^\\p{L}\\p{N}._-]", "");
        return t.substring(0, Math.min(2, t.length())) + "*";
    }

    /**
     * The network an address is in, never the address itself: the first two numbers of an IPv4 address
     * ("192.0.x"), the first two groups of an IPv6 one ("2001:db8:x"). Anything that is not an address
     * (the header it comes from can hold whatever a visitor typed) is "unknown", so it is never logged.
     */
    static String network(String ip) {
        if (ip == null || ip.length() > 64) return "unknown";
        String t = ip.trim();
        // Four plain numbers or an IPv6 address: none of the shorter or hexadecimal spellings of IPv4.
        if (t.indexOf(':') < 0 && !t.matches("\\d{1,3}(\\.\\d{1,3}){3}")) return "unknown";
        try {
            byte[] b = java.net.InetAddress.ofLiteral(t).getAddress();
            if (b.length == 4) return (b[0] & 0xff) + "." + (b[1] & 0xff) + ".x";
            return Integer.toHexString((b[0] & 0xff) << 8 | (b[1] & 0xff)) + ":"
                    + Integer.toHexString((b[2] & 0xff) << 8 | (b[3] & 0xff)) + ":x";
        } catch (IllegalArgumentException notAnAddress) {
            return "unknown";
        }
    }

    static String logSafe(String s) {
        if (s == null) return "-";
        String t = s.replaceAll("\\p{Cntrl}", "");
        return t.length() > 80 ? t.substring(0, 80) + "…" : t;
    }
}
