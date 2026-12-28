package eu.osmosis.auth;

import jakarta.servlet.http.HttpServletRequest;
import jakarta.servlet.http.HttpServletResponse;
import java.time.Instant;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Controller;
import org.springframework.ui.Model;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.ModelAttribute;
import org.springframework.web.bind.annotation.PostMapping;
import org.springframework.web.bind.annotation.RequestParam;

/**
 * Whoever holds an invite from the owner ({@link InviteStore}) may ask for an account, once; nobody gets in with
 * one until the owner gives it a role on the admin dashboard. A sign-up never sets a cookie.
 */
@Controller
public class SignupController {

    private static final Logger log = LoggerFactory.getLogger(SignupController.class);

    private final String owner;
    private final int maxWaiting;
    private final Site site;
    private final Passwords passwords;
    private final UserStore store;
    private final InviteStore invites;
    private final SignupThrottle throttle;
    private final Notifier notifier;
    private final ClientIp clientIp;

    public SignupController(@Value("${app.admin.username:}") String owner,
                            // At most this many accounts waiting for a role at once.
                            @Value("${osmosis.auth.signup.max-waiting:50}") int maxWaiting,
                            Site site, Passwords passwords, UserStore store, InviteStore invites,
                            SignupThrottle throttle, Notifier notifier, ClientIp clientIp) {
        this.owner = owner;
        this.maxWaiting = maxWaiting;
        this.site = site;
        this.passwords = passwords;
        this.store = store;
        this.invites = invites;
        this.throttle = throttle;
        this.notifier = notifier;
        this.clientIp = clientIp;
    }

    @ModelAttribute("assets")
    public String assets() {
        return site.loginUrl();
    }

    @GetMapping("/signup")
    public String form(@RequestParam(required = false) String next,
                       @RequestParam(defaultValue = "") String invite,
                       HttpServletResponse response,
                       Model model) {
        keep(model, next, invite);
        // Opening the link uses nothing up: chat apps open it too, for its preview.
        try {
            if (!invites.open(invite, now())) return uninvited(response, model, invite, 200);
        } catch (UserStore.Unavailable e) {
            return refuse(response, model, 503, "unavailable");
        }
        return "signup";
    }

    @PostMapping("/signup")
    public String signup(@RequestParam(defaultValue = "") String username,
                         @RequestParam(defaultValue = "") String password,
                         @RequestParam(defaultValue = "") String confirm,
                         @RequestParam(required = false) String next,
                         @RequestParam(defaultValue = "") String invite,
                         HttpServletRequest request,
                         HttpServletResponse response,
                         Model model) {
        keep(model, next, invite);
        String name = UserNames.normalize(username);
        model.addAttribute("username", UserNames.wellFormed(name) ? name : "");

        // Only this page may send the form: a sign-up forged from another site is refused before
        // anything is counted or stored.
        if (!sameOrigin(request)) {
            return refuse(response, model, 403, "origin");
        }
        // Before anything is counted: without an invite nobody can use up the limits the invited share.
        try {
            if (!invites.open(invite, now())) return uninvited(response, model, invite, 403);
        } catch (UserStore.Unavailable e) {
            return refuse(response, model, 503, "unavailable");
        }
        // Everything refused from here on leaves the invite good for another try.
        if (!UserNames.wellFormed(name)) return refuse(response, model, 400, "name");
        if (!UserNames.passwordAcceptable(password)) return refuse(response, model, 400, "password");
        if (!password.equals(confirm)) return refuse(response, model, 400, "confirm");

        String ip = clientIp.of(request);
        if (!throttle.tryAttempt(clientIp.counted(request))) {
            log.warn("Sign-up throttled: clientIp={}", LoginController.logSafe(ip));
            return refuse(response, model, 429, "throttled");
        }
        if (!throttle.dayAllows()) return refuse(response, model, 429, "day");
        try {
            if (store.countWaiting() >= maxWaiting) return refuse(response, model, 429, "full");
            String hash = passwords.encode(password);
            String code = passwords.signupCode(name, password);
            // A free name, a taken one and a reserved one (the owner's among them) all get the very same
            // answer, as slowly and as rarely: sign-up cannot be used to find out which names exist. The
            // person finds out from the owner, who sees their code only when the account was really made.
            // The invite is used up either way, for the same reason.
            long now = now();
            Optional<Boolean> made = invites.use(invite, now,
                    () -> !UserNames.reserved(name, owner) && store.create(name, hash, now, code));
            if (made.isEmpty()) return uninvited(response, model, invite, 403);   // used a moment ago, by the same form sent twice
            if (made.get()) {
                log.info("New account made, waiting for the owner's approval");
                notifier.newSignup();
            } else {
                log.info("Sign-up for a name that is taken or reserved: nothing made");
            }
            model.addAttribute("code", code.substring(0, 3) + " " + code.substring(3));
        } catch (Passwords.Busy e) {
            return refuse(response, model, 503, "busy");
        } catch (UserStore.Unavailable e) {
            return refuse(response, model, 503, "unavailable");
        }
        // Counted whether or not the name was free, or the day's cap would tell the two apart.
        throttle.recordAnswered();
        model.addAttribute("kind", "waiting");
        return "notice";
    }

    private static long now() {
        return Instant.now().getEpochSecond();
    }

    // What the form carries on to its next showing.
    private void keep(Model model, String next, String invite) {
        model.addAttribute("next", site.checkedNext(next));
        model.addAttribute("invite", InviteStore.wellFormed(invite) ? invite : "");
    }

    /** No form without an invite: a page that says to ask the owner for one, or for a new one when this one is over. */
    private static String uninvited(HttpServletResponse response, Model model, String invite, int status) {
        response.setStatus(invite.isEmpty() ? status : 410);
        model.addAttribute("kind", invite.isEmpty() ? "uninvited" : "oldinvite");
        return "notice";
    }

    private static String refuse(HttpServletResponse response, Model model, int status, String why) {
        response.setStatus(status);
        model.addAttribute("problem", why);
        return "signup";
    }

    // A browser marks a form it sends from this page as Sec-Fetch-Site: same-origin and gives its
    // Origin; one sent from anywhere else says so. Neither header at all is refused too.
    private boolean sameOrigin(HttpServletRequest request) {
        String fetchSite = request.getHeader("Sec-Fetch-Site");
        String origin = request.getHeader("Origin");
        if (fetchSite == null && origin == null) return false;
        if (fetchSite != null && !fetchSite.equals("same-origin")) return false;
        if (origin != null) {
            String own = ownOrigin(request);
            String login = loginOrigin();
            if (!origin.equals(own) && !origin.equals(login)) return false;
        }
        return true;
    }

    private static String ownOrigin(HttpServletRequest r) {
        String scheme = r.getScheme();
        int port = r.getServerPort();
        boolean dflt = port < 0 || ("https".equals(scheme) && port == 443) || ("http".equals(scheme) && port == 80);
        return scheme + "://" + r.getServerName() + (dflt ? "" : ":" + port);
    }

    private String loginOrigin() {
        java.net.URI u = java.net.URI.create(site.loginUrl());
        return u.getScheme() + "://" + u.getRawAuthority();
    }
}
