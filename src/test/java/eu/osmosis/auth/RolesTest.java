package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import java.util.stream.Stream;
import org.junit.jupiter.api.BeforeAll;
import org.junit.jupiter.api.Test;

/** Roles, what each reaches, which sign-ins need what, and which names may be taken. */
class RolesTest {

    static final Site SITE = new Site("example.test", "", "", "");

    // The roles and privileges a new database starts with.
    @BeforeAll
    static void starter() {
        Catalog.useStarter();
    }

    @Test
    void theRolesAsWrittenDown() {
        assertEquals(List.of("*"), Roles.privileges("osmosis"));
        assertEquals(List.of("notes:view"), Roles.privileges("guest"));
        assertEquals(List.of("notes:view", "notes:edit"), Roles.privileges("editor"));
        assertEquals(List.of(), Roles.privileges("superuser"));
        assertEquals(List.of("osmosis", "guest", "editor"), List.copyOf(Roles.all().keySet()));
    }

    @Test
    void everyRoleHandsOutOnlyListedPrivileges() {
        for (var r : Roles.all().entrySet()) {
            for (String p : r.getValue()) {
                assertTrue(p.equals(Roles.ALL) || Privileges.known(p), r.getKey() + " holds " + p + ", which is not listed");
            }
        }
        assertEquals(Privileges.all().size(), Privileges.all().stream().map(Privileges.Privilege::name).distinct().count(),
                "each privilege listed once");
        for (Privileges.Privilege p : Privileges.all()) {
            assertTrue(p.name().matches("[a-z-]+:[a-z]+"), p.name());
            assertFalse(p.wholeServer() && p.ownerOnly(), p.name());
        }
    }

    @Test
    void aRoleRowCannotHandOutMoreThanItMay() {
        try {
            var listed = new java.util.ArrayList<>(Privileges.all());
            listed.add(new Privileges.Privilege("session:control", "Sessions", "control", true, false));
            listed.add(new Privileges.Privilege("admin:users", "Admin", "users", false, true));
            Catalog.use(listed, java.util.Map.of("guest",
                    List.of("*", "notes:*", "session:control", "admin:users", "made-up:view", "notes:view")));
            assertEquals(List.of("notes:view"), Roles.privileges("guest"));
            assertEquals(List.of("*"), Roles.privileges("osmosis"));
        } finally {
            Catalog.useStarter();
        }
    }

    @Test
    void whatCoversWhat() {
        List<String> guest = Roles.privileges("guest");
        assertTrue(Roles.has(List.of("*"), "coder:*"));
        assertTrue(Roles.has(List.of("*"), "anything:at-all"));
        assertTrue(Roles.has(guest, "notes:*"));
        assertTrue(Roles.has(guest, "notes:view"));
        assertFalse(Roles.has(guest, "notes:edit"));
        assertFalse(Roles.has(guest, "home:*"));
        assertFalse(Roles.has(guest, "notes-extra:*"));
        assertFalse(Roles.has(guest, "coder:*"));
        assertFalse(Roles.has(guest, "admin:*"));
        assertFalse(Roles.has(List.of("notes:"), "notes:*"));
        assertFalse(Roles.has(List.of(), "notes:*"));
        assertFalse(Roles.has(null, "notes:*"));
        assertFalse(Roles.has(guest, null));
    }

    @Test
    void whatEachSignInNeeds() {
        assertEquals("notes:*", SITE.requiredFor("https://notes.example.test/lights"));
        assertEquals("notes:*", SITE.requiredFor("https://NOTES.example.test/"));
        assertEquals("coder:*", SITE.requiredFor("https://coder.example.test/"));
        assertEquals("a:*", SITE.requiredFor("https://a.cart.example.test/"), "the first label of the host (contract)");
        assertEquals("admin:*", SITE.requiredFor("https://admin.example.test/"));
        assertNull(SITE.requiredFor("https://example.test/"));
        assertNull(SITE.requiredFor("https://auth.example.test/"));
        assertNull(SITE.requiredFor("https://evil.example/"));
        assertEquals("Notes", Site.appName("notes:*"));
        assertEquals("Sessions", Site.appName("session:*"));
        assertEquals("Coder", Site.appName("coder:*"));
        assertEquals("Admin", Site.appName("admin:*"));
        assertEquals("Cart", Site.appName("cart:*"), "an app the list does not name");
    }

    @Test
    void theOwnersRoleNeverCountsForAnyoneElse() {
        assertEquals(List.of(), effective());
        assertEquals(List.of(), effective("osmosis"));
        assertEquals(List.of(), effective("superuser"));
        assertEquals(List.of("guest", "editor"), effective("editor", "osmosis", "guest", "superuser"));
    }

    private static List<String> effective(String... held) {
        List<UserStore.Held> roles = Stream.of(held).map(r -> new UserStore.Held(r, null)).toList();
        return Access.effectiveRoles(new UserStore.User("", "someone", "", roles, 0, null, 0, null))
                .stream().map(UserStore.Held::role).toList();
    }

    @Test
    void severalRolesReachWhatAnyOfThemDoesEachOnce() {
        assertEquals(List.of("notes:view", "notes:edit"), Roles.privileges(List.of("guest", "editor")));
        assertEquals(List.of("notes:view"), Roles.privileges(List.of("superuser", "guest")));
        assertEquals(List.of(), Roles.privileges(List.of()));
    }

    @Test
    void names() {
        assertEquals("alice", UserNames.normalize("  Alice "));
        for (String ok : new String[] {"abc", "a.b", "0ne", "a_b-c.d", "a".repeat(32)}) {
            assertTrue(UserNames.wellFormed(ok), ok);
        }
        for (String bad : new String[] {"ab", "-ab", ".ab", "_ab", "a b", "a/b", "Abc", "a".repeat(33), "", null}) {
            assertFalse(UserNames.wellFormed(bad), String.valueOf(bad));
        }
        assertTrue(UserNames.reserved("admin", "osmosis"));
        assertTrue(UserNames.reserved("osmosis", "someone"));
        assertTrue(UserNames.reserved("tester", "Tester"));
        assertFalse(UserNames.reserved("alice", "osmosis"));
        assertFalse(UserNames.passwordAcceptable("1234567"));
        assertTrue(UserNames.passwordAcceptable("12345678"));
        assertTrue(UserNames.passwordAcceptable("x".repeat(128)));
        assertFalse(UserNames.passwordAcceptable("x".repeat(129)));
        assertFalse(UserNames.passwordAcceptable(null));
    }
}
