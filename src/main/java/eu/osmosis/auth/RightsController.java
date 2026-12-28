package eu.osmosis.auth;

import jakarta.servlet.http.HttpServletRequest;
import java.time.Instant;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.Set;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.http.HttpHeaders;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RequestParam;
import org.springframework.web.bind.annotation.RestController;

/**
 * What a person may do, by name or by {@linkplain AccountIds id} instead of by cookie: for an app that let a program
 * act for someone (an AI with a token of its own) and must stop it the moment that person's access ends. Someone
 * without any rights gets the same answer as a name or an id nobody has, so it never tells which exist. It answers
 * only on this machine's own door (127.0.0.1), never on a site visitors reach.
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
     * Asked with {@code user} or {@code id}, never both. The answer repeats what was asked and adds the other one:
     * asked by id, {@code user} is the name of today. {@code since}: anything given in this person's name up to that
     * second no longer counts (their account is newer, or they signed out everywhere).
     */
    @GetMapping("/internal/rights")
    public ResponseEntity<Map<String, Object>> rights(@RequestParam(defaultValue = "") String user,
            @RequestParam(required = false) String id, HttpServletRequest request) {
        if (!HERE.contains(request.getServerName())) return ResponseEntity.notFound().build();
        if (id != null && !user.isEmpty()) return answer(400, Map.of("error", "ask by user or by id"));
        if (id != null ? id.equals(AccountIds.OWNER) : owner.equals(user)) {
            return answer(200, body(AccountIds.OWNER, owner, true, Roles.privileges(Roles.OWNER), ownerSignOut.cutoff()));
        }
        try {
            UserStore.User u = (id != null ? store.findById(id)
                    : UserNames.wellFormed(user) ? store.find(user) : Optional.<UserStore.User>empty()).orElse(null);
            List<String> privileges = u == null ? List.of()
                    : Roles.privileges(Access.activeRoles(u, Instant.now().getEpochSecond()));
            if (privileges.isEmpty()) return answer(200, body(id, id != null ? null : user, false, List.of(), 0));
            return answer(200, body(u.id(), u.username(), false, privileges, Math.max(u.createdAt(), u.sessionsValidAfter())));
        } catch (UserStore.Unavailable e) {
            return answer(503, Map.of("error", "unavailable"));
        }
    }

    private static Map<String, Object> body(String id, String user, boolean owner, List<String> privileges, long since) {
        Map<String, Object> body = new LinkedHashMap<>();
        body.put("id", id);
        body.put("user", user);
        body.put("owner", owner);
        body.put("privileges", privileges);
        body.put("since", since);
        return body;
    }

    private static ResponseEntity<Map<String, Object>> answer(int status, Map<String, Object> body) {
        return ResponseEntity.status(status).header(HttpHeaders.CACHE_CONTROL, "no-store").body(body);
    }
}
