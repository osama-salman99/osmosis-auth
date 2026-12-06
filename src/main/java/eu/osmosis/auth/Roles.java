package eu.osmosis.auth;

import java.util.Collection;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

/**
 * The roles, written down here and nowhere else: the dashboard can hand a role out but never change
 * what one reaches. A privilege is {@code <prefix>:<action>}, the prefix being the service's own
 * subdomain ({@code home-control:lights}).
 */
final class Roles {

    /** The owner's role. Only the owner holds it; the server refuses to give it to anyone else. */
    static final String OWNER = "osmosis";

    /** Every privilege, including ones that do not exist yet. */
    static final String ALL = "*";

    // Insertion order is the order the dashboard lists them in.
    private static final Map<String, List<String>> PRIVILEGES = new LinkedHashMap<>();
    static {
        PRIVILEGES.put(OWNER, List.of(ALL));
        PRIVILEGES.put("guest", List.of("home-control:lights"));
        // The television's own account: it plays the videos on Stream and keeps its place in them, nothing else.
        PRIVILEGES.put("tv", List.of("stream:view", "stream:watch"));
    }

    private Roles() {}

    /** True for a role written down here. */
    static boolean exists(String role) {
        return role != null && PRIVILEGES.containsKey(role);
    }

    /** What a role reaches; nothing for no role or one that is no longer written down. */
    static List<String> privileges(String role) {
        return role == null ? List.of() : PRIVILEGES.getOrDefault(role, List.of());
    }

    /** Every role with what it reaches, the owner's first. */
    static Map<String, List<String>> all() {
        return java.util.Collections.unmodifiableMap(PRIVILEGES);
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
