package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class LoginThrottleTest {

    @Test
    void aWholeIpv6NetworkIsOneVisitor() {
        assertEquals(ClientIp.network("2001:db8:1:2::1"), ClientIp.network("2001:db8:1:2:aaaa:bbbb:cccc:dddd"));
        assertNotEquals(ClientIp.network("2001:db8:1:2::1"), ClientIp.network("2001:db8:1:3::1"));
        assertEquals("192.0.2.1", ClientIp.network("192.0.2.1"));
        assertNotEquals(ClientIp.network("192.0.2.1"), ClientIp.network("192.0.2.2"));
        assertEquals("192.0.2.1", ClientIp.network("::ffff:192.0.2.1"));
        assertEquals("not:an:address", ClientIp.network("not:an:address"));
    }

    @Test
    void aTryIsCountedAtOnceAndCanBeTakenBack() {
        LoginThrottle t = new LoginThrottle();
        for (int i = 0; i < LoginThrottle.MAX_FAILURES; i++) assertTrue(t.tryTake("1.2.3.4"));
        assertFalse(t.tryTake("1.2.3.4"));
        t.giveBack("1.2.3.4");
        assertTrue(t.tryTake("1.2.3.4"));
        assertFalse(t.tryTake("1.2.3.4"));
    }

    @Test
    void notBlockedBelowLimit() {
        LoginThrottle t = new LoginThrottle();
        for (int i = 0; i < LoginThrottle.MAX_FAILURES - 1; i++) {
            t.recordFailure("1.2.3.4");
        }
        assertFalse(t.isBlocked("1.2.3.4"), "should not block below the failure cap");
    }

    @Test
    void blocksAtLimit() {
        LoginThrottle t = new LoginThrottle();
        for (int i = 0; i < LoginThrottle.MAX_FAILURES; i++) {
            t.recordFailure("1.2.3.4");
        }
        assertTrue(t.isBlocked("1.2.3.4"), "should block once the cap is reached");
    }

    @Test
    void isPerIpNotGlobal() {
        LoginThrottle t = new LoginThrottle();
        for (int i = 0; i < LoginThrottle.MAX_FAILURES; i++) {
            t.recordFailure("1.2.3.4");
        }
        assertFalse(t.isBlocked("9.9.9.9"), "a different IP must be unaffected — no global lockout");
    }

    @Test
    void successResetsTheIp() {
        LoginThrottle t = new LoginThrottle();
        for (int i = 0; i < LoginThrottle.MAX_FAILURES; i++) {
            t.recordFailure("1.2.3.4");
        }
        t.reset("1.2.3.4");
        assertFalse(t.isBlocked("1.2.3.4"), "a successful login clears the IP");
    }

    @Test
    void trackedIpsStayBoundedUnderAFloodOfDistinctIps() {
        LoginThrottle t = new LoginThrottle();
        // A spray of far more than the cap of *live* distinct IPs (none decayed) must not grow the
        // map past the bound -- the failure sweep() alone couldn't reclaim these (all still in-window).
        for (int i = 0; i < LoginThrottle.MAX_TRACKED_IPS + 5_000; i++) {
            t.recordFailure("10." + (i >> 16 & 0xff) + "." + (i >> 8 & 0xff) + "." + (i & 0xff));
        }
        assertTrue(t.trackedIps() <= LoginThrottle.MAX_TRACKED_IPS,
                "map must stay bounded at the cap under a distinct-IP flood, got " + t.trackedIps());
    }
}
