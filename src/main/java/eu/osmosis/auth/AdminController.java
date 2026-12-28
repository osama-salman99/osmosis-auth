package eu.osmosis.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.time.Instant;
import java.util.ArrayList;
import java.util.HexFormat;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Locale;
import java.util.Map;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.core.io.ClassPathResource;
import org.springframework.core.io.Resource;
import org.springframework.http.CacheControl;
import org.springframework.http.HttpHeaders;
import org.springframework.http.HttpStatus;
import org.springframework.http.MediaType;
import org.springframework.http.ResponseEntity;
import org.springframework.stereotype.Controller;
import org.springframework.web.bind.annotation.CookieValue;
import org.springframework.web.bind.annotation.DeleteMapping;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.PathVariable;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.PutMapping;
import org.springframework.web.bind.annotation.RequestBody;
import org.springframework.web.bind.annotation.ResponseBody;
import org.springframework.web.servlet.ModelAndView;

/**
 * The admin dashboard, on its own host: every account, and the owner handing roles out. Only the
 * owner gets in. Every change goes through the JSON API under /api/users, which takes only requests
 * from this dashboard's own origin carrying the page's token. The server, not the page, refuses to
 * give anyone the owner's role and refuses any change to the owner.
 */
@Controller
@AdminHost
public class AdminController {

    private static final Logger log = LoggerFactory.getLogger(AdminController.class);

    static final String CSRF_HEADER = "X-CSRF-Token";
    /** The longest a role can be given "for a while"; longer is "for good". */
    static final int MAX_DAYS = 366;
    private static final List<String> ICONS = List.of(
            "favicon.svg", "favicon.png", "apple-touch-icon.png", "icon-192.png", "icon-512.png",
            "icon-maskable-512.png", "brand.css", "manifest.json", "startup-dark.png");

    private final String ssoKey;
    private final String owner;
    private final Site site;
    private final Access access;
    // Admin's logo as part of the page: the favicon's own drawing and colours, which the page itself then paints for
    // the look it is in. As a picture it picked by itself, on the iPhone sometimes the light-page colour on dark.
    static final String LOGO = logo();

    private final UserStore store;
    private final WebPush push;
    private final PushStore phones;
    private final InviteStore invites;
    private final AccountThrottle throttle;
    private final OwnerSignOut ownerSignOut;

    public AdminController(@Value("${SSO_SIGNING_KEY:}") String ssoKey,
                           @Value("${app.admin.username:}") String owner,
                           Site site, Access access, UserStore store, WebPush push, PushStore phones,
                           InviteStore invites, AccountThrottle throttle, OwnerSignOut ownerSignOut) {
        this.ssoKey = ssoKey;
        this.owner = owner;
        this.site = site;
        this.access = access;
        this.store = store;
        this.push = push;
        this.phones = phones;
        this.invites = invites;
        this.throttle = throttle;
        this.ownerSignOut = ownerSignOut;
    }

    private static String logo() {
        try {
            String svg = new ClassPathResource("admin/favicon.svg").getContentAsString(java.nio.charset.StandardCharsets.UTF_8);
            return svg.substring(svg.indexOf("<svg")).strip().replaceFirst("<svg ", "<svg class=\"logo\" aria-hidden=\"true\" ");
        } catch (java.io.IOException e) {
            throw new java.io.UncheckedIOException(e);
        }
    }

    // Wrong passwords new devices tried at an account this hour, and whether that has locked new
    // devices out of it for now: the owner sees someone guessing while it happens.
    private void putTries(Map<String, Object> m, String key) {
        int tries = throttle.recentFailures(key);
        m.put("wrongTries", tries);
        m.put("lockedForNewDevices", tries >= AccountThrottle.MAX_FAILURES);
    }

    @GetMapping("/")
    public Object page(@CookieValue(name = SsoCookie.NAME, required = false) String cookie,
                       HttpServletRequest request, HttpServletResponse response) {
        SsoCookie.Identity id = access.identity(cookie);
        if (id == null) {
            return ResponseEntity.status(HttpStatus.FOUND)
                    .header(HttpHeaders.LOCATION, site.loginUrl() + "?next=" + LoginController.urlEncode(site.adminUrl()))
                    .header(HttpHeaders.CACHE_CONTROL, "no-store")
                    .build();
        }
        if (!id.owner()) return LoginController.noAccessResponse(request, "admin:*", site.adminUrl(), site);
        guard(response);
        ModelAndView mv = new ModelAndView("admin");
        mv.addObject("csrf", csrfToken(cookie));
        mv.addObject("owner", owner);
        mv.addObject("logo", LOGO);
        mv.addObject("signOutUrl", site.logoutUrl(site.adminUrl()));
        return mv;
    }

    /**
     * The admin dashboard's own icons, colour, home-screen manifest and start-up screens, public like the login page's.
     * The colour and the manifest take their cache headers from {@link CachePolicyConfig}, not from here.
     */
    @GetMapping({"/favicon.svg", "/favicon.png", "/apple-touch-icon.png", "/icon-192.png", "/icon-512.png",
            "/icon-maskable-512.png", "/brand.css", "/manifest.json", "/startup-dark.png"})
    public ResponseEntity<Resource> icon(HttpServletRequest request) {
        String name = request.getRequestURI().substring(1);
        if (!ICONS.contains(name)) return ResponseEntity.notFound().build();
        MediaType type = name.endsWith(".svg") ? MediaType.valueOf("image/svg+xml")
                : name.endsWith(".css") ? MediaType.valueOf("text/css")
                : name.endsWith(".json") ? MediaType.valueOf("application/manifest+json") : MediaType.IMAGE_PNG;
        return ResponseEntity.ok().contentType(type)
                .cacheControl(CacheControl.maxAge(java.time.Duration.ofHours(1)).cachePublic())
                .body(new ClassPathResource("admin/" + name));
    }

    /**
     * The worker that draws Admin's notifications on the phone. Public, like the icons: the phone fetches it on its
     * own, and it holds nothing but drawing code. Never stored by Cloudflare, so a new release reaches the phone.
     */
    @GetMapping("/sw.js")
    public ResponseEntity<Resource> serviceWorker() {
        return ResponseEntity.ok().contentType(MediaType.valueOf("text/javascript"))
                .header(HttpHeaders.CACHE_CONTROL, CachePolicyConfig.NO_STORE)
                .body(new ClassPathResource("admin/sw.js"));
    }

    /** The public half of Admin's signing key, which the phone signs up with. The owner only. */
    @GetMapping(value = "/api/push/key", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<?> pushKey(@CookieValue(name = SsoCookie.NAME, required = false) String cookie) {
        ResponseEntity<?> refused = ownerOnly(cookie);
        if (refused != null) return refused;
        try {
            return json(200, Map.of("key", push.publicKey()));
        } catch (UserStore.Unavailable e) {
            return json(503, Map.of("error", "unavailable"));
        }
    }

    /**
     * The owner's phone signing up for Admin's notifications, as its browser describes the subscription
     * ({endpoint, keys: {p256dh, auth}}). Sent on every open of the home-screen app, so a phone iOS quietly signed
     * out comes back by itself. A change (it decides which phone hears about sign-ups), so it needs this page's
     * origin and token like every other change. A new phone gets a first notification at once.
     */
    @PutMapping(value = "/api/push/subscription", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<?> subscribe(@RequestBody(required = false) Map<String, Object> body,
                                       @CookieValue(name = SsoCookie.NAME, required = false) String cookie,
                                       HttpServletRequest request) {
        ResponseEntity<?> refused = changeAllowed(cookie, request, null);
        if (refused != null) return refused;
        Object endpoint = body == null ? null : body.get("endpoint");
        Object keys = body == null ? null : body.get("keys");
        if (!(endpoint instanceof String e) || e.length() > 1000 || !WebPush.isPushService(e)
                || !(keys instanceof Map<?, ?> k)
                || !(k.get("p256dh") instanceof String p256dh) || !(k.get("auth") instanceof String auth)
                || p256dh.length() > 200 || auth.length() > 100) {
            return json(400, Map.of("error", "not a push subscription"));
        }
        PushStore.Phone phone = new PushStore.Phone(e, p256dh, auth);
        boolean fresh;
        try {
            fresh = phones.keep(phone);
        } catch (UserStore.Unavailable x) {
            return json(503, Map.of("error", "unavailable"));
        }
        boolean sent = fresh && push.sendTo(phone, "Admin", "Notifications are on: you will hear when someone signs up.",
                "/", "welcome");
        if (fresh) log.info("A phone turned Admin's notifications on");
        return json(200, Map.of("subscribed", true, "sent", sent));
    }

    @GetMapping(value = "/api/users", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<?> users(@CookieValue(name = SsoCookie.NAME, required = false) String cookie) {
        ResponseEntity<?> refused = ownerOnly(cookie);
        if (refused != null) return refused;
        List<Map<String, Object>> users = new ArrayList<>();
        try {
            for (UserStore.User u : store.all()) {
                if (isOwner(u.username())) continue;
                Map<String, Object> m = new LinkedHashMap<>();
                m.put("username", u.username());
                m.put("role", Access.effectiveRole(u.role()));
                m.put("roleUntil", Access.effectiveRole(u.role()) == null ? null : u.roleUntil());
                m.put("createdAt", u.createdAt());
                m.put("lastSignIn", u.lastSignIn());
                // What the person was shown when they asked: the owner lets in whoever can tell them this code.
                if (Access.effectiveRole(u.role()) == null) m.put("code", u.signupCode());
                putTries(m, AccountThrottle.key(false, u.username()));
                users.add(m);
            }
        } catch (UserStore.Unavailable e) {
            return json(503, Map.of("error", "unavailable"));
        }
        List<Map<String, Object>> roles = new ArrayList<>();
        for (Map.Entry<String, List<String>> r : Roles.all().entrySet()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", r.getKey());
            m.put("privileges", r.getValue());
            m.put("reaches", r.getValue().stream().map(AdminController::describe).toList());
            m.put("assignable", !Roles.OWNER.equals(r.getKey()));
            roles.add(m);
        }
        // Every privilege there is, with the roles that hold it: the owner's covers them all.
        List<Map<String, Object>> privileges = new ArrayList<>();
        for (Privileges.Privilege p : Privileges.all()) {
            Map<String, Object> m = new LinkedHashMap<>();
            m.put("name", p.name());
            m.put("app", p.app());
            m.put("does", p.does());
            m.put("wholeServer", p.wholeServer());
            m.put("ownerOnly", p.ownerOnly());
            m.put("roles", Roles.all().entrySet().stream()
                    .filter(r -> Roles.has(r.getValue(), p.name())).map(Map.Entry::getKey).toList());
            privileges.add(m);
        }
        Map<String, Object> body = new LinkedHashMap<>();
        Map<String, Object> ownerBody = new LinkedHashMap<>();
        ownerBody.put("username", owner);
        ownerBody.put("role", Roles.OWNER);
        putTries(ownerBody, AccountThrottle.key(true, owner));
        body.put("owner", ownerBody);
        body.put("users", users);
        body.put("roles", roles);
        body.put("privileges", privileges);
        // The token for the cookie this refresh came with: a page left open while the owner signed in
        // again (a new cookie) takes it up and its next change still goes through.
        body.put("csrf", csrfToken(cookie));
        return json(200, body);
    }

    /** A new invite to sign up, as the link to send: it works once, for a week. */
    @PostMapping(value = "/api/invites", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<?> invite(@CookieValue(name = SsoCookie.NAME, required = false) String cookie,
                                    HttpServletRequest request) {
        ResponseEntity<?> refused = changeAllowed(cookie, request, null);
        if (refused != null) return refused;
        try {
            String invite = invites.make(Instant.now().getEpochSecond());
            log.info("Owner made an invite");
            return json(200, Map.of("url", site.loginUrl() + "signup?invite=" + invite));
        } catch (UserStore.Unavailable e) {
            return json(503, Map.of("error", "unavailable"));
        }
    }

    @PostMapping(value = "/api/users/{name}/role", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<?> setRole(@PathVariable String name,
                                     @RequestBody(required = false) Map<String, Object> body,
                                     @CookieValue(name = SsoCookie.NAME, required = false) String cookie,
                                     HttpServletRequest request) {
        ResponseEntity<?> refused = changeAllowed(cookie, request, name);
        if (refused != null) return refused;
        Object r = body == null ? null : body.get("role");
        if (r != null && !(r instanceof String)) return json(400, Map.of("error", "unknown role"));
        String role = r == null || ((String) r).isEmpty() ? null : (String) r;
        if (Roles.OWNER.equals(role)) return json(400, Map.of("error", "only the owner holds osmosis"));
        if (role != null && !Roles.exists(role)) return json(400, Map.of("error", "unknown role"));
        // For a while: {"days": 7} ends the role a week from now; no days (or null) is for good.
        Object d = body == null ? null : body.get("days");
        Long until = null;
        if (d != null) {
            if (!(d instanceof Integer days) || days < 1 || days > MAX_DAYS) return json(400, Map.of("error", "days"));
            until = Instant.now().getEpochSecond() + days * 86_400L;
        }
        try {
            if (!store.setRole(name, role, until)) return json(404, Map.of("error", "no such user"));
        } catch (UserStore.Unavailable e) {
            return json(503, Map.of("error", "unavailable"));
        }
        log.info("Owner changed an account's role to {}{}", role == null ? "none" : role,
                role != null && until != null ? " for " + d + " days" : "");
        return json(200, Map.of("ok", true));
    }

    @PostMapping(value = "/api/users/{name}/sign-out", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<?> signOutEverywhere(@PathVariable String name,
                                               @CookieValue(name = SsoCookie.NAME, required = false) String cookie,
                                               HttpServletRequest request) {
        ResponseEntity<?> refused = changeAllowed(cookie, request, name);
        if (refused != null) return refused;
        try {
            if (!store.signOutEverywhere(name, Instant.now().getEpochSecond())) {
                return json(404, Map.of("error", "no such user"));
            }
        } catch (UserStore.Unavailable e) {
            return json(503, Map.of("error", "unavailable"));
        }
        log.info("Owner signed an account out everywhere");
        return json(200, Map.of("ok", true));
    }

    /**
     * The owner's own "sign out everywhere": every owner cookie made before now stops working on every
     * device (a lost phone included), and this device gets a fresh one so it stays signed in. The page's
     * token belongs to the old cookie, so the new one comes back with it.
     */
    @PostMapping(value = "/api/owner/sign-out-others", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<?> signOutOtherDevices(@CookieValue(name = SsoCookie.NAME, required = false) String cookie,
                                                 HttpServletRequest request) {
        ResponseEntity<?> refused = changeAllowed(cookie, request, null);
        if (refused != null) return refused;
        long now = Instant.now().getEpochSecond();
        try {
            ownerSignOut.signOutEverywhere(now);
        } catch (java.io.IOException e) {
            log.warn("Owner sign-out everywhere not saved ({})", e.getClass().getSimpleName());
            return json(503, Map.of("error", "unavailable"));
        }
        long exp = now + SsoCookie.MAX_AGE_SECONDS;
        String fresh = SsoCookie.mint(ssoKey, owner, exp);
        while (access.signedOut(fresh)) fresh = SsoCookie.mint(ssoKey, owner, ++exp);
        log.info("Owner signed their other devices out");
        return ResponseEntity.ok().header(HttpHeaders.CACHE_CONTROL, "no-store")
                .header(HttpHeaders.SET_COOKIE,
                        SsoCookie.setCookieHeader(fresh, SsoCookie.MAX_AGE_SECONDS, site.domain(), request.isSecure()))
                .contentType(MediaType.APPLICATION_JSON).body(Map.of("ok", true, "csrf", csrfToken(fresh)));
    }

    @DeleteMapping(value = "/api/users/{name}", produces = MediaType.APPLICATION_JSON_VALUE)
    @ResponseBody
    public ResponseEntity<?> remove(@PathVariable String name,
                                    @CookieValue(name = SsoCookie.NAME, required = false) String cookie,
                                    HttpServletRequest request) {
        ResponseEntity<?> refused = changeAllowed(cookie, request, name);
        if (refused != null) return refused;
        try {
            if (!store.delete(name)) return json(404, Map.of("error", "no such user"));
        } catch (UserStore.Unavailable e) {
            return json(503, Map.of("error", "unavailable"));
        }
        log.info("Owner removed an account");
        return json(200, Map.of("ok", true));
    }

    private boolean isOwner(String name) {
        return name != null && name.toLowerCase(Locale.ROOT).equals(owner.toLowerCase(Locale.ROOT));
    }

    private ResponseEntity<?> ownerOnly(String cookie) {
        SsoCookie.Identity id = access.identity(cookie);
        if (id == null) return json(401, Map.of("error", "not signed in"));
        if (!id.owner()) return json(403, Map.of("error", "no access"));
        return null;
    }

    // A change needs the owner, this dashboard's exact origin and the page's token, and is never to
    // the owner.
    private ResponseEntity<?> changeAllowed(String cookie, HttpServletRequest request, String target) {
        ResponseEntity<?> refused = ownerOnly(cookie);
        if (refused != null) return refused;
        String origin = request.getHeader("Origin");
        String token = request.getHeader(CSRF_HEADER);
        if (origin == null || !origin.equals(site.adminOrigin()) || token == null
                || !MessageDigest.isEqual(token.getBytes(StandardCharsets.UTF_8),
                        csrfToken(cookie).getBytes(StandardCharsets.UTF_8))) {
            log.warn("Admin change refused: wrong origin or token");
            return json(403, Map.of("error", "csrf"));
        }
        if (isOwner(target)) return json(403, Map.of("error", "the owner can't be changed"));
        return null;
    }

    // Bound to the very cookie the page was opened with, so it is useless to anyone without it and
    // dies with it.
    String csrfToken(String cookie) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(ssoKey.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            byte[] k = mac.doFinal("osmosis-admin-csrf".getBytes(StandardCharsets.UTF_8));
            mac.init(new SecretKeySpec(k, "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(cookie.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
        }
    }

    // What a privilege lets someone do, in words for the roles legend.
    static String describe(String privilege) {
        if (Roles.ALL.equals(privilege)) return "Everything";
        int colon = privilege.indexOf(':');
        if (colon < 0) return privilege;
        String app = Site.appName(privilege.substring(0, colon));
        String action = privilege.substring(colon + 1);
        return action.equals("*") ? app : app + " " + action;
    }

    private void guard(HttpServletResponse response) {
        // The owner's page: checked with the server before every reuse, and kept by the phone only, never by
        // Cloudflare. Not no-store, which bars the back/forward cache, so coming back to Admin reloaded it from
        // blank. Everything a signed-out visitor or anyone else gets (the sign-in redirect, 401, 403) stays no-store.
        response.setHeader(HttpHeaders.CACHE_CONTROL, "private, no-cache");
        response.setHeader("Referrer-Policy", "same-origin");
    }

    private static ResponseEntity<Object> json(int status, Object body) {
        return ResponseEntity.status(status).header(HttpHeaders.CACHE_CONTROL, "no-store")
                .contentType(MediaType.APPLICATION_JSON).body(body);
    }
}
