package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import org.junit.jupiter.api.Test;

class SsoCookieTest {

    // Pinned cross-language interop vector — the same (key, user, exp) mints this exact string in
    // crawler-core, vps-health (Go) and server.py (Python). If it breaks, single sign-on breaks.
    private static final String KEY = "testkey123";
    private static final String USER = "owner";
    private static final long EXP = 9999999999L;
    private static final String REF =
            "b3duZXI6OTk5OTk5OTk5OTphMTdlOTZhZDBlZjg0YTcyYTUxZjQxZWY4ODI5MzY5M2EyMDhkOTI1ZWQzMTg0M2JiYzkzZTNkOGY1Y2NjNGM5";

    @Test
    void mintMatchesTheCrossLanguageVector() {
        assertEquals(REF, SsoCookie.mint(KEY, USER, EXP));
    }

    @Test
    void validation() {
        assertTrue(SsoCookie.valid(KEY, REF, 0));
        assertFalse(SsoCookie.valid("wrongkey", REF, 0), "wrong key");
        assertFalse(SsoCookie.valid(KEY, REF, EXP), "expired (now == exp)");
        assertFalse(SsoCookie.valid(KEY, "not-base64!!", 0), "garbage");
        assertFalse(SsoCookie.valid(KEY, "", 0), "empty");
    }
}
