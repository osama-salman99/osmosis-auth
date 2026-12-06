package eu.osmosis.auth;

import java.util.List;

/**
 * Every privilege the services ask for, as the admin dashboard lists them: what each one lets
 * someone do, in a few words. The services declare them on their own routes; this is the list a
 * person reads. A role here may only hand out what is on it (RolesTest checks that).
 */
final class Privileges {

    /**
     * One privilege: its name ({@code <prefix>:<action>}), what it lets someone do, whether it
     * reaches the whole server (never for anyone but the owner), and whether only the owner can
     * ever hold it.
     */
    record Privilege(String name, String does, boolean wholeServer, boolean ownerOnly) {
        String app() {
            return Site.appName(name);
        }
    }

    private static Privilege of(String name, String does) {
        return new Privilege(name, does, false, false);
    }

    // Grouped by service, in the launcher's order of everyday use.
    static final List<Privilege> ALL = List.of(
            of("home-control:lights", "Switch lights and scenes, follow the sensor"),
            of("home-control:view", "See the whole house"),
            of("home-control:edit", "Change the house's settings"),
            of("cart:view", "See the lists"),
            of("cart:edit", "Change the lists"),
            of("care:view", "See the routine"),
            of("care:edit", "Change the routine"),
            of("milestones:view", "See milestones"),
            of("milestones:edit", "Change milestones"),
            of("transport:view", "See trips"),
            of("orders:view", "See orders"),
            of("orders:edit", "Change orders"),
            of("mail:view", "See mail filters"),
            of("mail:edit", "Change mail filters"),
            of("gold:view", "See purchases"),
            of("gold:edit", "Change purchases"),
            of("closet:view", "See the closet and its pictures"),
            of("closet:edit", "Make pictures, change the wardrobe"),
            of("stream:view", "Watch videos"),
            of("stream:watch", "Keep the place in a video"),
            of("stream:edit", "Add, rename and delete videos"),
            of("media:view", "See files"),
            of("media:edit", "Upload and delete files"),
            of("home:view", "See the planner"),
            of("home:edit", "Change the planner"),
            of("health:view", "See the dashboard"),
            new Privilege("health:edit", "Mark warnings seen, phone alerts", false, true),
            new Privilege("deploy:view", "See releases and deploys", false, true),
            new Privilege("deploy:edit", "Deploy, roll back and remove apps", true, false),
            of("session:view", "See Claude sessions"),
            new Privilege("session:control", "Start and stop Claude sessions", true, false),
            new Privilege("coder:use", "Open the workspace", true, false),
            new Privilege("admin:users", "Approve and manage accounts", false, true));

    private Privileges() {}

    /** True when {@code name} is on the list. */
    static boolean known(String name) {
        return ALL.stream().anyMatch(p -> p.name().equals(name));
    }
}
