package eu.osmosis.auth;

import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * What a person may do, by name instead of by cookie: for an app that let a program act for someone (an AI with a
 * token of its own) and must stop it the moment that person's access ends. It says nothing about whether a name
 * exists, and answers only on this machine's own door (127.0.0.1), never on a site visitors reach.
 */
@RestController
public class RightsController {

    private static final Set<String> HERE = Set.of("127.0.0.1", "localhost");

    private final String owner;
    private final UserStore store;
    private final OwnerSignOut ownerSignOut;

    public RightsController(@Value("${app.admin.username:}") String owner, UserStore store, OwnerSignOut ownerSignOut) {
        this.owner = owner;
        this.store = store;
        this.ownerSignOut = ownerSignOut;
    }

    /**
     * {@code since}: anything given in this person's name up to that second no longer counts (their account is newer,
     * or they signed out everywhere).
     */
    @GetMapping("/internal/rights")
    public ResponseEntity<Map<String, Object>> rights(@RequestParam(defaultValue = "") String user, HttpServletRequest request) {
        if (!HERE.contains(request.getServerName())) return ResponseEntity.notFound().build();
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("user", user);
        body.put("owner", false);
        body.put("privileges", List.of());
        body.put("since", 0L);
        if (user.equals(owner)) {
            body.put("owner", true);
            body.put("privileges", Roles.privileges(Roles.OWNER));
            body.put("since", ownerSignOut.cutoff());
        } else if (UserNames.wellFormed(user)) {
            try {
                store.find(user).ifPresent(u -> {
                    body.put("privileges", Roles.privileges(Access.activeRoles(u, Instant.now().getEpochSecond())));
                    body.put("since", Math.max(u.createdAt(), u.sessionsValidAfter()));
                });
            } catch (UserStore.Unavailable e) {
                return ResponseEntity.status(503).header(HttpHeaders.CACHE_CONTROL, "no-store").body(Map.of("error", "unavailable"));
            }
        }
        return ResponseEntity.ok().header(HttpHeaders.CACHE_CONTROL, "no-store").body(body);
    }
}
