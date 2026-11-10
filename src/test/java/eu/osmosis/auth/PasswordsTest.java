package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotEquals;
import static org.junit.jupiter.api.Assertions.assertThrows;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.time.Duration;
import org.junit.jupiter.api.Test;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;

class PasswordsTest {

    static final Passwords P = new Passwords(TestLogin.PEPPER);

    @Test
    void refusesToRunWithoutAProperPepper() {
        assertThrows(IllegalStateException.class, () -> new Passwords(""));
        assertThrows(IllegalStateException.class, () -> new Passwords((String) null));
        String short31 = "x".repeat(31);
        IllegalStateException e = assertThrows(IllegalStateException.class, () -> new Passwords(short31));
        assertFalse(e.getMessage().contains(short31), "never says what it was given");
    }

    @Test
    void newHashesAreArgon2idOverThePepperedPassword() {
        String h = P.encode("correct horse");
        assertTrue(h.startsWith("$argon2id$v=19$m=65536,t=3,p=4$"), h.substring(0, 32));
        assertNotEquals(h, P.encode("correct horse"), "salted");
        assertTrue(P.matches("correct horse", h));
        assertFalse(P.matches("correct horsE", h));
        assertFalse(P.matches(null, h));
        assertFalse(P.needsUpgrade(h));
        // The same hash with another pepper is useless: a copy of the database alone cannot be guessed against.
        assertFalse(new Passwords(TestLogin.PEPPER.replace('0', '1')).matches("correct horse", h));
    }

    @Test
    void oldBcryptHashesStillWorkAndAreDueForAnUpgrade() {
        String b = new BCryptPasswordEncoder(4).encode("old one");
        assertTrue(P.matches("old one", b));
        assertFalse(P.matches("old two", b));
        assertTrue(P.needsUpgrade(b));
    }

    @Test
    void anythingUnrecognisedNeverMatches() {
        for (String stored : new String[] {null, "", "plain text", "{noop}old one", "$argon2i$v=19$m=1,t=1,p=1$AA$AA"}) {
            assertFalse(P.matches("old one", stored));
            assertTrue(P.needsUpgrade(stored));
        }
    }

    @Test
    void aThirdCheckWaitsThenIsTurnedAway() throws Exception {
        Passwords p = new Passwords(TestLogin.PEPPER, Duration.ofMillis(100));
        String h = p.encode("x");
        p.holdAllSlots();
        try {
            assertThrows(Passwords.Busy.class, () -> p.matches("x", h));
            assertThrows(Passwords.Busy.class, () -> p.burn("x"));
            assertThrows(Passwords.Busy.class, () -> p.encode("x"));
        } finally {
            p.releaseAllSlots();
        }
        assertTrue(p.matches("x", h));
    }
}
