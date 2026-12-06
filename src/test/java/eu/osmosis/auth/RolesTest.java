package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.List;
import org.junit.jupiter.api.Test;

/** Roles, what each reaches, which sign-ins need what, and which names may be taken. */
class RolesTest {

    static final Site SITE = new Site("example.test", "", "", "");

    @Test
    void theRolesAsWrittenDown() {
        assertEquals(List.of("*"), Roles.privileges("osmosis"));
        assertEquals(List.of("home-control:lights"), Roles.privileges("guest"));
        assertEquals(List.of(), Roles.privileges(null));
        assertEquals(List.of(), Roles.privileges("superuser"));
        assertEquals(List.of("stream:view", "stream:watch"), Roles.privileges("tv"));
        assertEquals(List.of("osmosis", "guest", "tv"), List.copyOf(Roles.all().keySet()));
    }

    @Test
    void everyRoleHandsOutOnlyListedPrivileges() {
        for (var r : Roles.all().entrySet()) {
            for (String p : r.getValue()) {
                assertTrue(p.equals(Roles.ALL) || Privileges.known(p), r.getKey() + " holds " + p + ", which is not listed");
            }
        }
        assertEquals(Privileges.ALL.size(), Privileges.ALL.stream().map(Privileges.Privilege::name).distinct().count(),
                "each privilege listed once");
        for (Privileges.Privilege p : Privileges.ALL) {
            assertTrue(p.name().matches("[a-z-]+:[a-z]+"), p.name());
            assertFalse(p.wholeServer() && p.ownerOnly(), p.name());
        }
    }

    @Test
    void whatCoversWhat() {
        List<String> guest = Roles.privileges("guest");
        assertTrue(Roles.has(List.of("*"), "coder:*"));
        assertTrue(Roles.has(List.of("*"), "anything:at-all"));
        assertTrue(Roles.has(guest, "home-control:*"));
        assertTrue(Roles.has(guest, "home-control:lights"));
        assertFalse(Roles.has(guest, "home-control:heating"));
        assertFalse(Roles.has(guest, "home:*"));
        assertFalse(Roles.has(guest, "home-control-extra:*"));
        assertFalse(Roles.has(guest, "coder:*"));
        assertFalse(Roles.has(guest, "admin:*"));
        assertFalse(Roles.has(List.of("home-control:"), "home-control:*"));
        assertFalse(Roles.has(List.of(), "home-control:*"));
        assertFalse(Roles.has(null, "home-control:*"));
        assertFalse(Roles.has(guest, null));
    }

    /** The television's account opens Stream to watch, and not one other thing on the server. */
    @Test
    void theTvRoleOnlyWatches() {
        List<String> tv = Roles.privileges("tv");
        assertTrue(Roles.has(tv, "stream:*"), "it may sign in to Stream");
        assertTrue(Roles.has(tv, "stream:view"));
        assertTrue(Roles.has(tv, "stream:watch"));
        assertFalse(Roles.has(tv, "stream:edit"), "it may not add, rename or delete");
        for (Privileges.Privilege p : Privileges.ALL) {
            if (!p.name().startsWith("stream:")) {
                assertFalse(Roles.has(tv, p.name()), p.name());
                assertFalse(Roles.has(tv, p.name().substring(0, p.name().indexOf(':')) + ":*"), p.name());
            }
        }
        assertFalse(Roles.has(Roles.privileges("guest"), "stream:*"), "a guest gets no videos");
    }

    @Test
    void whatEachSignInNeeds() {
        assertEquals("home-control:*", SITE.requiredFor("https://home-control.example.test/lights"));
        assertEquals("home-control:*", SITE.requiredFor("https://HOME-CONTROL.example.test/"));
        assertEquals("coder:*", SITE.requiredFor("https://coder.example.test/"));
        assertEquals("a:*", SITE.requiredFor("https://a.cart.example.test/"), "the first label of the host (contract)");
        assertEquals("admin:*", SITE.requiredFor("https://admin.example.test/"));
        assertNull(SITE.requiredFor("https://example.test/"));
        assertNull(SITE.requiredFor("https://auth.example.test/"));
        assertNull(SITE.requiredFor("https://evil.example/"));
        assertEquals("Home Control", Site.appName("home-control:*"));
        assertEquals("Sessions", Site.appName("session:*"));
        assertEquals("Coder", Site.appName("coder:*"));
        assertEquals("Admin", Site.appName("admin:*"));
        assertEquals("Cart", Site.appName("cart:*"));
    }

    @Test
    void theOwnersRoleNeverCountsForAnyoneElse() {
        assertNull(Access.effectiveRole(null));
        assertNull(Access.effectiveRole("osmosis"));
        assertNull(Access.effectiveRole("superuser"));
        assertEquals("guest", Access.effectiveRole("guest"));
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
