package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;
import static org.springframework.test.web.servlet.request.MockMvcRequestBuilders.post;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.header;
import static org.springframework.test.web.servlet.result.MockMvcResultMatchers.status;

import java.io.IOException;
import java.io.UncheckedIOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.attribute.PosixFilePermissions;
import java.util.regex.Matcher;
import java.util.regex.Pattern;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.webmvc.test.autoconfigure.AutoConfigureMockMvc;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * A correct sign-in replaces the owner's old bcrypt hash with a peppered Argon2id one and saves it
 * to the settings file, so the next start uses it too.
 */
@SpringBootTest(properties = "osmosis.auth.failed-login-delay=0ms")
@AutoConfigureMockMvc
@DirtiesContext(classMode = DirtiesContext.ClassMode.AFTER_EACH_TEST_METHOD)
class HashUpgradeTest {

    static final Path DIR;
    static final Path FILE;
    static {
        try {
            DIR = Files.createTempDirectory("hash-upgrade");
            FILE = DIR.resolve("owner.env");
        } catch (IOException e) {
            throw new UncheckedIOException(e);
        }
    }

    /** The folder holds a copy of the test login's settings; never leave it in /tmp. */
    @org.junit.jupiter.api.AfterAll
    static void removeFolder() throws IOException {
        try (var files = Files.walk(DIR)) {
            for (Path p : files.sorted(java.util.Comparator.reverseOrder()).toList()) Files.deleteIfExists(p);
        }
    }

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) throws IOException {
        TestLogin.register(r);
        Files.writeString(FILE, "ADMIN_USERNAME=" + TestLogin.USERNAME + "\nADMIN_PASSWORD_HASH="
                + TestLogin.HASH + "\nSSO_SIGNING_KEY=" + TestLogin.SSO_KEY + "\n");
        Files.setPosixFilePermissions(FILE, PosixFilePermissions.fromString("rw-------"));
        r.add("osmosis.auth.password-hash-file", FILE::toString);
    }

    @Autowired
    MockMvc mvc;

    void signIn(String password, int expected) throws Exception {
        mvc.perform(post("/login").param("username", TestLogin.USERNAME).param("password", password))
                .andExpect(status().is(expected));
    }

    String savedHash() throws IOException {
        Matcher m = Pattern.compile("(?m)^ADMIN_PASSWORD_HASH=(.*)$").matcher(Files.readString(FILE));
        assertTrue(m.find());
        return m.group(1);
    }

    @Test
    void aCorrectSignInSavesAnArgon2idHash() throws Exception {
        signIn(TestLogin.PASSWORD, 302);
        String saved = savedHash();
        assertTrue(saved.startsWith("$argon2id$v=19$m=65536,t=3,p=4$"), "saved as Argon2id at the contract's cost");
        Passwords passwords = new Passwords(TestLogin.PEPPER);
        assertTrue(passwords.matches(TestLogin.PASSWORD, saved), "still the same password");
        assertFalse(new Passwords(TestLogin.PEPPER.replace('0', '1')).matches(TestLogin.PASSWORD, saved),
                "useless without the pepper");
        assertTrue(Files.readString(FILE).contains("SSO_SIGNING_KEY=" + TestLogin.SSO_KEY + "\n"), "other lines kept");
        assertEquals("rw-------", PosixFilePermissions.toString(Files.getPosixFilePermissions(FILE)));
        try (var s = Files.list(DIR)) {
            assertTrue(s.anyMatch(p -> p.getFileName().toString().startsWith("owner.env.bak-")), "old file kept");
        }
        // The running service switched to the new hash and still lets the same password in.
        mvc.perform(post("/login").param("username", TestLogin.USERNAME).param("password", TestLogin.PASSWORD))
                .andExpect(status().is3xxRedirection())
                .andExpect(header().exists("Set-Cookie"));
    }

    @Test
    void aWrongPasswordChangesNothing() throws Exception {
        signIn("wrong", 302);
        assertEquals(TestLogin.HASH, savedHash());
    }
}
