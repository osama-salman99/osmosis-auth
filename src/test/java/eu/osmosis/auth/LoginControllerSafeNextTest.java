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

    /** The check for the tests' domain, with no home address set. */
    static String safeNext(String next) {
        return LoginController.safeNext(next, "example.test", "");
    }

    static String safeNext(String next, String domain, String homeUrl) {
        return LoginController.safeNext(next, domain, homeUrl);
    }

    private static final String DEFAULT = "https://example.test/";

    @Test
    void keepsOurOwnHttpsUrls() {
        assertEquals("https://example.test/", safeNext("https://example.test/"));
        assertEquals(
                "https://app.example.test/dashboard?x=1",
                safeNext("https://app.example.test/dashboard?x=1"));
    }

    @Test
    void nullOrBlankFallsBackToDefault() {
        assertEquals(DEFAULT, safeNext(null));
        assertEquals(DEFAULT, safeNext(""));
        assertEquals(DEFAULT, safeNext("   "));
    }

    @Test
    void rejectsForeignAndSpoofedHosts() {
        // Outright foreign host.
        assertEquals(DEFAULT, safeNext("https://evil.com/"));
        // Suffix attack: our domain as a label of theirs.
        assertEquals(DEFAULT, safeNext("https://example.test.evil.com/"));
        // Missing-dot prefix attack: endsWith("example.test") would pass, endsWith(".example.test") must not.
        assertEquals(DEFAULT, safeNext("https://evilexample.test/"));
        assertEquals(DEFAULT, safeNext("https://example.testevil.com/"));
        // Userinfo attack: the real host is evil.com; URI.getHost() must be what we check.
        assertEquals(DEFAULT, safeNext("https://example.test@evil.com/"));
    }

    @Test
    void rejectsNonHttpsAndSchemelessTargets() {
        assertEquals(DEFAULT, safeNext("http://app.example.test/"));
        assertEquals(DEFAULT, safeNext("javascript:alert(1)"));
        assertEquals(DEFAULT, safeNext("//evil.com/"));
        assertEquals(DEFAULT, safeNext("ftp://example.test/"));
    }
}
