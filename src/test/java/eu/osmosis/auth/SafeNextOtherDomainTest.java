package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;

import org.junit.jupiter.api.Test;

/**
 * {@link LoginController#safeNext(String, String, String)} for a domain other than example.test: the
 * same open-redirect bypasses {@link LoginControllerSafeNextTest} pins, plus the local-setup rules.
 */
class SafeNextOtherDomainTest {

    private static final String HOME = "https://example.org/";

    private static String safe(String next) {
        return LoginController.safeNext(next, "example.org", "");
    }

    @Test
    void keepsHostsUnderTheDomainWhateverTheirCase() {
        assertEquals("https://example.org/", safe("https://example.org/"));
        assertEquals("https://app.example.org/a?b=1", safe("https://app.example.org/a?b=1"));
        assertEquals("https://App.Example.ORG/", safe("https://App.Example.ORG/"));
    }

    @Test
    void rejectsTheUsualBypasses() {
        assertEquals(HOME, safe("https://example.test/"));
        assertEquals(HOME, safe("https://example.org.evil.com/"));
        assertEquals(HOME, safe("https://evilexample.org/"));
        assertEquals(HOME, safe("https://example.org@evil.com/"));
        assertEquals(HOME, safe("http://app.example.org/"));
        assertEquals(HOME, safe("//evil.com/"));
        assertEquals(HOME, safe("javascript:alert(1)"));
    }

    @Test
    void aConfiguredHomeReplacesTheDefaultFallback() {
        String home = "https://start.example.org/";
        assertEquals(home, LoginController.safeNext(null, "example.org", home));
        assertEquals(home, LoginController.safeNext("https://evil.com/", "example.org", home));
    }

    @Test
    void theDomainIsTidiedBeforeUse() {
        assertEquals("https://app.example.org/", LoginController.safeNext("https://app.example.org/", " .Example.ORG ", ""));
    }

    /** No certificate on a local setup, so http is fine there, but only for that exact host. */
    @Test
    void aLocalSetupAllowsHttpForThatHostOnly() {
        assertEquals("http://localhost:8130/", LoginController.safeNext("http://localhost:8130/", "localhost", ""));
        assertEquals("http://localhost/", LoginController.safeNext("http://evil.localhost/", "localhost", ""));
        assertEquals("http://localhost/", LoginController.safeNext("http://evil.com/", "localhost", ""));
        assertEquals("http://192.168.1.20:8100/",
                LoginController.safeNext("http://192.168.1.20:8100/", "192.168.1.20", ""));
        assertEquals("http://192.168.1.20/",
                LoginController.safeNext("http://192.168.1.2/", "192.168.1.20", ""));
    }
}
