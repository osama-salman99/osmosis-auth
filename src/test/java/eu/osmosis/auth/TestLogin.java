package eu.osmosis.auth;

import java.time.Duration;
import java.util.UUID;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;

/** A throwaway owner account, pepper and user database for the tests that go through the real controllers. */
final class TestLogin {

    static final String USERNAME = "tester";
    static final String PASSWORD = "correct horse battery staple";
    // Cost 4, the lowest BCrypt allows, so the tests don't spend seconds hashing.
    static final String SSO_KEY = "test-signing-key";
    static final String HASH = new BCryptPasswordEncoder(4).encode(PASSWORD);
    static final String PEPPER = "test-pepper-0123456789abcdef-0123456789abcdef";

    private TestLogin() {}

    /**
     * The service's password checks at a tiny Argon2id cost (64 KiB, one pass), for the tests that sign
     * in dozens of times: at the real cost those runs took most of the build. HashUpgradeTest and
     * PasswordsTest keep the real cost, which is what they check. Used through {@code @TestBean}.
     */
    static Passwords cheapPasswords() {
        return new Passwords(PEPPER, Duration.ofSeconds(5), 64, 1);
    }

    /** As {@link #cheapPasswords}, but a busy check gives up after 200 ms (the busy-slot test). */
    static Passwords cheapPasswordsQuickBusy() {
        return new Passwords(PEPPER, Duration.ofMillis(200), 64, 1);
    }

    /** A fresh in-memory database that speaks PostgreSQL's dialect, one per test context. */
    static String h2Url() {
        return "jdbc:h2:mem:" + UUID.randomUUID()
                + ";MODE=PostgreSQL;DATABASE_TO_LOWER=TRUE;DEFAULT_NULL_ORDERING=HIGH;DB_CLOSE_DELAY=-1";
    }

    static void register(DynamicPropertyRegistry r) {
        r.add("SSO_SIGNING_KEY", () -> SSO_KEY);
        r.add("PASSWORD_PEPPER", () -> PEPPER);
        r.add("app.admin.username", () -> USERNAME);
        r.add("app.admin.password-hash", () -> HASH);
        String url = h2Url();
        r.add("spring.datasource.url", () -> url);
        r.add("spring.datasource.username", () -> "sa");
        r.add("spring.datasource.password", () -> "");
        // Never a real push from a test: nothing listens on the discard port.
        r.add("osmosis.auth.notify-url", () -> "http://127.0.0.1:9/notify");
        // Each test context its own owner sign-out file, never the real one.
        String cutoff = ownerSignOutFile();
        r.add("osmosis.auth.owner-sign-out-file", () -> cutoff);
    }

    static String ownerSignOutFile() {
        try {
            return java.nio.file.Files.createTempDirectory("owner-sign-out").resolve("owner-signed-out-before").toString();
        } catch (java.io.IOException e) {
            throw new IllegalStateException(e);
        }
    }

    /** As {@link #register}, but the user database is a PostgreSQL address nothing listens on. */
    static void registerDatabaseDown(DynamicPropertyRegistry r) {
        register(r);
        r.add("spring.datasource.url", () -> "jdbc:postgresql://127.0.0.1:1/osmosis_auth?connectTimeout=1");
        r.add("spring.datasource.username", () -> "osmosis_auth");
        // Hikari's minimum: every request in these tests waits this long for the database.
        r.add("spring.datasource.hikari.connection-timeout", () -> "250");
    }
}
