package eu.osmosis.auth;

import java.util.List;

/**
 * Every privilege the services ask for, as the admin dashboard lists them: what each one lets
 * someone do, in a few words. The services declare them on their own routes; this is the list a
 * person reads, kept in the {@code privileges} table ({@link Catalog}). A role may only hand out
 * what is on it.
 */
final class Privileges {

    /**
     * One privilege: its name ({@code <prefix>:<action>}), the app's name as people know it, what it
     * lets someone do, whether it reaches the whole server (never for anyone but the owner), and
     * whether only the owner can ever hold it.
     */
    record Privilege(String name, String app, String does, boolean wholeServer, boolean ownerOnly) {}

    private static volatile List<Privilege> all = List.of();

    private Privileges() {}

    /** The list as the table has it, in its order. */
    static List<Privilege> all() {
        return all;
    }

    static void use(List<Privilege> privileges) {
        all = List.copyOf(privileges);
    }

    /** The listed privilege called {@code name}, or null. */
    static Privilege find(String name) {
        for (Privilege p : all) {
            if (p.name().equals(name)) return p;
        }
        return null;
    }

    /** True when {@code name} is on the list. */
    static boolean known(String name) {
        return all.stream().anyMatch(p -> p.name().equals(name));
    }

    /** The app's name for a privilege prefix ({@code notes}), from the list, or "" when none names it. */
    static String appOf(String prefix) {
        for (Privilege p : all) {
            if (p.name().startsWith(prefix + ":") && p.app() != null && !p.app().isBlank()) return p.app();
        }
        return "";
    }
}
