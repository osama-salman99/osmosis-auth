package eu.osmosis.auth;

import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.context.DynamicPropertyRegistry;

/** A throwaway account for the tests that log in through the real controller. */
final class TestLogin {

    static final String USERNAME = "tester";
    static final String PASSWORD = "correct horse battery staple";
    // Cost 4, the lowest BCrypt allows, so the tests don't spend seconds hashing.
    static final String SSO_KEY = "test-signing-key";
    static final String HASH = new BCryptPasswordEncoder(4).encode(PASSWORD);

    private TestLogin() {}

    static void register(DynamicPropertyRegistry r) {
        r.add("SSO_SIGNING_KEY", () -> SSO_KEY);
        r.add("app.admin.username", () -> USERNAME);
        r.add("app.admin.password-hash", () -> HASH);
    }
}
