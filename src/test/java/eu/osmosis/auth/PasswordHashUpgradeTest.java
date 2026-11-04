package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.nio.file.Files;
import java.nio.file.Path;
import org.junit.jupiter.api.Test;
import org.junit.jupiter.api.io.TempDir;

class PasswordHashUpgradeTest {

    @TempDir
    Path dir;

    @Test
    void readsTheStrength() {
        assertEquals(10, PasswordHashUpgrade.strength("$2y$10$abc"));
        assertEquals(12, PasswordHashUpgrade.strength("$2a$12$abc"));
        assertEquals(10, PasswordHashUpgrade.strength("nonsense"));
    }

    @Test
    void keepsQuotesAndRefusesAFileWithoutTheLine() throws Exception {
        Path f = dir.resolve("a.env");
        Files.writeString(f, "X=1\nADMIN_PASSWORD_HASH='$2y$10$old'\n");
        assertTrue(PasswordHashUpgrade.save(f, "$2a$12$new"));
        assertEquals("X=1\nADMIN_PASSWORD_HASH='$2a$12$new'\n", Files.readString(f));

        Path g = dir.resolve("b.env");
        Files.writeString(g, "X=1\n");
        assertFalse(PasswordHashUpgrade.save(g, "$2a$12$new"));
        assertEquals("X=1\n", Files.readString(g));
    }
}
