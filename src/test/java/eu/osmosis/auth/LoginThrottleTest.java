package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class LoginThrottleTest {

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
}
