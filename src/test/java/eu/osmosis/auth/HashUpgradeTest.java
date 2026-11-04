package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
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
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.annotation.DirtiesContext;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.web.servlet.MockMvc;

/**
 * A correct sign-in moves a weaker stored hash up to the configured strength and saves it to the
 * settings file, so the next start uses it too. Strength 5 here (the test hash is 4) keeps it fast.
 */
@SpringBootTest(properties = {"osmosis.auth.failed-login-delay=0ms", "osmosis.auth.bcrypt-strength=5"})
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
    void aCorrectSignInSavesAStrongerHash() throws Exception {
        signIn(TestLogin.PASSWORD, 302);
        String saved = savedHash();
        assertEquals("05", saved.split("\\$")[2], "saved at the new strength");
        assertTrue(new BCryptPasswordEncoder().matches(TestLogin.PASSWORD, saved), "still the same password");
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
