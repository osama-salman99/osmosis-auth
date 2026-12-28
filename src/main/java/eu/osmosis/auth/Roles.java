package eu.osmosis.auth;

import java.util.Collection;
import java.util.Collections;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;

/**
 * The roles, kept in the {@code roles} table ({@link Catalog}): the dashboard can hand a role out but
 * never change what one reaches. A privilege is {@code <prefix>:<action>}, the prefix being the
 * service's own subdomain ({@code notes:view}).
 */
final class Roles {

    /** The owner's role. Only the owner holds it; the server refuses to give it to anyone else. */
    static final String OWNER = "osmosis";

    /** Every privilege, including ones that do not exist yet. */
    static final String ALL = "*";

    // Insertion order is the order the dashboard lists them in; the owner's first.
    private static volatile Map<String, List<String>> privileges = Map.of(OWNER, List.of(ALL));
    private static volatile boolean loaded;
    private static final Logger log = LoggerFactory.getLogger(Roles.class);

    private Roles() {}

    static void use(Map<String, List<String>> roles) {
        Map<String, List<String>> m = new LinkedHashMap<>();
        m.put(OWNER, List.of(ALL));
        roles.forEach((k, v) -> { if (!OWNER.equals(k)) m.put(k, handOut(k, v)); });
        privileges = Collections.unmodifiableMap(m);
        loaded = true;
    }

    /**
     * What a role other than the owner's may really hold: only privileges on the list that neither
     * reach the whole server nor belong to the owner alone. A wrong row in the roles table (a
     * {@code *}, a wildcard, a name nobody declared, {@code session:control}) is dropped, never used.
     */
    private static List<String> handOut(String role, List<String> asked) {
        List<String> kept = new java.util.ArrayList<>();
        for (String p : asked) {
            Privileges.Privilege known = Privileges.find(p);
            if (known != null && !known.wholeServer() && !known.ownerOnly()) {
                kept.add(p);
            } else {
                log.warn("Role {} may not hold {}; ignoring it", role, p);
            }
        }
        return List.copyOf(kept);
    }

    /** True once the roles have been read. */
    static boolean loaded() {
        return loaded;
    }

    /** True for a role written down. */
    static boolean exists(String role) {
        return role != null && privileges.containsKey(role);
    }

    /** What a role reaches; nothing for no role or one that is no longer written down. */
    static List<String> privileges(String role) {
        return role == null ? List.of() : privileges.getOrDefault(role, List.of());
    }

    /** What these roles reach together, each privilege once. */
    static List<String> privileges(Collection<String> roles) {
        Set<String> all = new LinkedHashSet<>();
        for (String r : roles) all.addAll(privileges(r));
        return List.copyOf(all);
    }

    /** Every role with what it reaches, the owner's first. */
    static Map<String, List<String>> all() {
        return privileges;
    }

    /**
     * Whether {@code held} covers {@code required}: {@code *} covers everything, a required
     * {@code x:*} is covered by any privilege of prefix {@code x}, anything else needs an exact match.
     */
    static boolean has(Collection<String> held, String required) {
        if (held == null || required == null) return false;
        if (held.contains(ALL)) return true;
        if (required.endsWith(":*")) {
            String prefix = required.substring(0, required.length() - 1); // keeps the colon
            for (String p : held) {
                if (p.startsWith(prefix) && p.length() > prefix.length()) return true;
            }
            return false;
        }
        return held.contains(required);
    }
}
