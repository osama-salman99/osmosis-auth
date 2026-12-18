package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.util.HexFormat;

import org.junit.jupiter.api.Test;

class SsoCookieTest {

    // Pinned cross-language interop vector — the same (key, user, exp) mints this exact string in
    // auth-core, vps-health (Go) and server.py (Python). If it breaks, single sign-on breaks.
    private static final String KEY = "testkey123";
    private static final String USER = "owner";
    private static final long EXP = 9999999999L;
    private static final String REF =
            "b3duZXI6OTk5OTk5OTk5OTphMTdlOTZhZDBlZjg0YTcyYTUxZjQxZWY4ODI5MzY5M2EyMDhkOTI1ZWQzMTg0M2JiYzkzZTNkOGY1Y2NjNGM5";

    @Test
    void mintMatchesTheCrossLanguageVector() {
        assertEquals(REF, SsoCookie.mint(KEY, USER, EXP));
    }

    static boolean valid(String key, String cookie, long now) {
        return SsoCookie.validate(key, USER, cookie, now) != null;
    }

    @Test
    void validation() {
        assertTrue(valid(KEY, REF, 0));
        assertFalse(valid("wrongkey", REF, 0), "wrong key");
        assertFalse(valid(KEY, REF, EXP), "expired (now == exp)");
        assertFalse(valid(KEY, "not-base64!!", 0), "garbage");
        assertFalse(valid(KEY, "", 0), "empty");
        assertFalse(valid(KEY, null, 0), "missing");
    }

    @Test
    void onlyTheSpellingMintWritesIsACookie() {
        // "owner:9999999999:<64 hex>" is 81 bytes: no padding. A 7-letter name gives one "=".
        String padded = SsoCookie.mint(KEY, "ownerly", EXP);
        assertTrue(padded.endsWith("=") && !padded.endsWith("=="));
        assertTrue(SsoCookie.validate(KEY, "ownerly", padded, 0) != null, "as minted");
        for (String other : SignOutTest.respelled(padded)) {
            assertFalse(SsoCookie.validate(KEY, "ownerly", other, 0) != null,
                    "the same cookie spelled another way still counts: it would slip past the signed-out list");
        }
        assertTrue(SignOutTest.respelled(padded).size() == 3);
    }

    // The contract's vectors (§2): the owner keeps v1, everyone else gets v2, never the other way round.
    static final String C_KEY = "test-signing-key-0123456789";
    static final String C_OWNER = "owner";
    static final long C_EXP = 4102444800L;
    static final String OWNER_V1 =
            "b3duZXI6NDEwMjQ0NDgwMDo0N2RlODcxNDA1MmFlN2VmMzgxMWQ1M2YwMWQ1ZmRmMWMyNGE1ZDc0MThjZjBmYmEzYWFjMTMyNjg5NjFjNzNh";
    static final String ALICE_V2 =
            "YWxpY2U6NDEwMjQ0NDgwMDoyOGY1NWQxMWYwODFlNmIzMGMzM2M1YzUwNDZlMjQ3NmRhNmE2MGQ3MGMyMTY5NjEwNzljYzgwOTU2MTc2NjU1";
    static final String ALICE_V1 =
            "YWxpY2U6NDEwMjQ0NDgwMDo1Zjk1MTU2YTY1YzEzNGZhNTUyMjdiZDk3NzUwMmIxZmM4MjljNTkyNDQ4YjhiNzJkMWM1MGZhMTQ3ODMyMjFm";
    static final String OWNER_V2 =
            "b3duZXI6NDEwMjQ0NDgwMDowNzY0NzgwODRmMjdiM2IzZjE1MmM2YmVmZDM3ZTUwNWE0NWYzMmE5NDdhMGQ2NDFjYjY3Y2ZkMjFhYzhiZDI3";

    @Test
    void contractVectorsMint() {
        assertEquals("3fa94106fbb9c67e7a02634c8c6cffc406a5341e2fb710f24facf8e2c8d4a53c",
                HexFormat.of().formatHex(SsoCookie.k2(C_KEY)));
        assertEquals(OWNER_V1, SsoCookie.mint(C_KEY, C_OWNER, C_EXP));
        assertEquals(ALICE_V2, SsoCookie.mintUser(C_KEY, "alice", C_EXP));
    }

    @Test
    void ownerOnlyByV1UsersOnlyByV2() {
        SsoCookie.Identity owner = SsoCookie.validate(C_KEY, C_OWNER, OWNER_V1, 0);
        assertNotNull(owner);
        assertTrue(owner.owner());
        assertEquals(C_OWNER, owner.user());
        assertEquals(C_EXP - SsoCookie.MAX_AGE_SECONDS, owner.issuedAt());

        SsoCookie.Identity alice = SsoCookie.validate(C_KEY, C_OWNER, ALICE_V2, 0);
        assertNotNull(alice);
        assertFalse(alice.owner());
        assertEquals("alice", alice.user());

        assertNull(SsoCookie.validate(C_KEY, C_OWNER, ALICE_V1, 0), "a v1 signature only ever means the owner");
        assertNull(SsoCookie.validate(C_KEY, C_OWNER, OWNER_V2, 0), "a v2 cookie can never claim the owner");
        assertNull(SsoCookie.validate(C_KEY, C_OWNER, ALICE_V2, C_EXP), "expired");
        assertNull(SsoCookie.validate("other-key", C_OWNER, ALICE_V2, 0), "wrong key");
    }
}
