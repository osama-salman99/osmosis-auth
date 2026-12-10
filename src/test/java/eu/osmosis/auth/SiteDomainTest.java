package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;

import org.junit.jupiter.api.Test;

/**
 * The cookie is shared by every host under one domain. That domain is configuration, so it has to
 * survive the ways people write it, and it must not produce a Domain a browser refuses.
 */
class SiteDomainTest {

    @Test
    void unsetOrBlankMeansThisFleetsOwnDomain() {
        // The domain must be set: a blank one stops the service rather than guess.
        assertThrows(IllegalStateException.class, () -> SsoCookie.siteDomain(null));
        assertThrows(IllegalStateException.class, () -> SsoCookie.siteDomain("  "));
        assertThrows(IllegalStateException.class, () -> new Site("", "", "", ""));
    }

    @Test
    void aLeadingDotSpacesAndCapitalsAreTidiedAway() {
        assertEquals("example.org", SsoCookie.siteDomain(" .Example.ORG "));
    }

    @Test
    void theCookieIsSharedWithEveryHostUnderTheDomain() {
        assertEquals("; Domain=.example.test", SsoCookie.domainAttribute("example.test"));
        assertEquals("; Domain=.example.org", SsoCookie.domainAttribute("example.org"));
    }

    /** Browsers refuse Domain=localhost or an IP; without a Domain the cookie still reaches every port. */
    @Test
    void localhostAndIpAddressesGetAHostOnlyCookie() {
        assertEquals("", SsoCookie.domainAttribute("localhost"));
        assertEquals("", SsoCookie.domainAttribute("192.168.1.20"));
        assertEquals("", SsoCookie.domainAttribute("nas"));
    }
}
