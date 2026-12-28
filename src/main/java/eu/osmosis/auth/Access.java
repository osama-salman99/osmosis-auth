package eu.osmosis.auth;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Who a cookie belongs to and what they may reach. No cookie someone signed out with counts, and no cookie
 * older than its account's last "sign out everywhere" (the owner's kept in a file, anyone else's in the
 * database). The owner needs nothing else; anyone else must still have an account.
 */
@Component
public class Access {

    /** A signed-in person: the answer /api/me gives. */
    public record Me(String id, String user, boolean owner, List<String> roles, List<String> privileges) {}

    private final String ssoKey;
    private final String owner;
    private final UserStore store;
    private final SignedOutCookies signedOut;
    private final OwnerSignOut ownerSignOut;

    public Access(@Value("${SSO_SIGNING_KEY:}") String ssoKey,
                  @Value("${app.admin.username:}") String owner,
                  UserStore store, SignedOutCookies signedOut, OwnerSignOut ownerSignOut) {
        if (owner == null || owner.isBlank()) {
            throw new IllegalStateException("ADMIN_USERNAME is not set: the owner's login name");
        }
        this.ssoKey = ssoKey;
        this.owner = owner;
        this.store = store;
        this.signedOut = signedOut;
        this.ownerSignOut = ownerSignOut;
    }

    /**
     * The cookie's identity by its signature, or null; also null for a cookie someone signed out with, and
     * for an owner cookie from before the owner's last "sign out everywhere". Never touches the database.
     */
    public SsoCookie.Identity identity(String cookie) {
        SsoCookie.Identity id = SsoCookie.validate(ssoKey, owner, cookie, Instant.now().getEpochSecond());
        if (id == null || signedOut.contains(cookie)) return null;
        if (id.owner() && id.issuedAt() <= ownerSignOut.cutoff()) return null;
        return id;
    }

    /** Signing out: the cookie, if it is a real one, stops signing anyone in everywhere, not only here. */
    public void signOut(String cookie) {
        SsoCookie.Identity id = identity(cookie);
        if (id != null) signedOut.add(cookie, id.exp());
    }

    /** True when this exact cookie was signed out with: a new one must not come out the same. */
    public boolean signedOut(String cookie) {
        return signedOut.contains(cookie);
    }

    /**
     * The person behind a cookie, or null when nobody is signed in by it (no cookie, a bad one, an
     * account that is gone, or one signed out everywhere since). Throws {@link UserStore.Unavailable}
     * when that takes the database and it is down; the owner never does.
     */
    public Me resolve(String cookie) {
        SsoCookie.Identity id = identity(cookie);
        if (id == null) return null;
        if (id.owner()) return new Me(AccountIds.OWNER, owner, true, List.of(Roles.OWNER), Roles.privileges(Roles.OWNER));
        Optional<UserStore.User> u = store.find(id.user());
        if (u.isEmpty()) return null;
        if (id.issuedAt() <= u.get().sessionsValidAfter()) return null;
        List<String> roles = activeRoles(u.get(), Instant.now().getEpochSecond());
        return new Me(u.get().id(), id.user(), false, roles, Roles.privileges(roles));
    }

    /** The roles that count for an account right now: not those given for a while that is over. */
    static List<String> activeRoles(UserStore.User u, long now) {
        return effectiveRoles(u).stream().filter(h -> !h.ended(now)).map(UserStore.Held::role).toList();
    }

    /**
     * The roles an account was given, ended or not, in the order the roles are listed. Only roles that are written
     * down count, and the owner's never does for someone who is not the owner.
     */
    static List<UserStore.Held> effectiveRoles(UserStore.User u) {
        return Roles.all().keySet().stream()
                .filter(r -> !Roles.OWNER.equals(r))
                .flatMap(r -> u.roles().stream().filter(h -> h.role().equals(r)))
                .toList();
    }
}
