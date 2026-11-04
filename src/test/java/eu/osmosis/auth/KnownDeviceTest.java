package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class KnownDeviceTest {

    @Test
    void onlyAnUnexpiredMarkSignedWithOurKeyCounts() {
        String mark = KnownDevice.mint("k", 2_000);
        assertTrue(KnownDevice.valid("k", mark, 1_000));
        assertFalse(KnownDevice.valid("k", mark, 2_000), "expired");
        assertFalse(KnownDevice.valid("other", mark, 1_000), "another key");
        assertFalse(KnownDevice.valid("k", mark.substring(1), 1_000), "tampered");
        assertFalse(KnownDevice.valid("k", "%%%", 1_000), "not base64");
        assertFalse(KnownDevice.valid("k", null, 1_000));
    }

    @Test
    void aLoginCookieIsNotADeviceMark() {
        // Same key, different derived key: the login cookie's signature must not pass here.
        assertFalse(KnownDevice.valid("k", SsoCookie.mint("k", "2000", 3_000), 1_000));
    }
}
