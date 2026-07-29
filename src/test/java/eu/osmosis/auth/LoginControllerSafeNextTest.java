package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

/**
 * Regression guard for {@link LoginController#safeNext}, the fleet's open-redirect defense: after a
 * successful login this is the ONLY thing standing between {@code ?next=} and a redirect to an
 * attacker's site. These vectors must always fall back to the default; a "simplification" that lets
 * any of them through re-opens a phishing hole (auth on our domain, land on theirs).
 */
class LoginControllerSafeNextTest {

    private static final String DEFAULT = "https://example.test/";

    @Test
    void keepsOurOwnHttpsUrls() {
        assertEquals("https://example.test/", LoginController.safeNext("https://example.test/"));
        assertEquals(
                "https://app.example.test/dashboard?x=1",
                LoginController.safeNext("https://app.example.test/dashboard?x=1"));
    }

    @Test
    void nullOrBlankFallsBackToDefault() {
        assertEquals(DEFAULT, LoginController.safeNext(null));
        assertEquals(DEFAULT, LoginController.safeNext(""));
        assertEquals(DEFAULT, LoginController.safeNext("   "));
    }

    @Test
    void rejectsForeignAndSpoofedHosts() {
        // Outright foreign host.
        assertEquals(DEFAULT, LoginController.safeNext("https://evil.com/"));
        // Suffix attack: our domain as a label of theirs.
        assertEquals(DEFAULT, LoginController.safeNext("https://example.test.evil.com/"));
        // Missing-dot prefix attack: endsWith("example.test") would pass, endsWith(".example.test") must not.
        assertEquals(DEFAULT, LoginController.safeNext("https://evilexample.test/"));
        assertEquals(DEFAULT, LoginController.safeNext("https://example.testevil.com/"));
        // Userinfo attack: the real host is evil.com; URI.getHost() must be what we check.
        assertEquals(DEFAULT, LoginController.safeNext("https://example.test@evil.com/"));
    }

    @Test
    void rejectsNonHttpsAndSchemelessTargets() {
        assertEquals(DEFAULT, LoginController.safeNext("http://app.example.test/"));
        assertEquals(DEFAULT, LoginController.safeNext("javascript:alert(1)"));
        assertEquals(DEFAULT, LoginController.safeNext("//evil.com/"));
        assertEquals(DEFAULT, LoginController.safeNext("ftp://example.test/"));
    }
}
