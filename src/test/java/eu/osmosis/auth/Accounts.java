package eu.osmosis.auth;

import jakarta.servlet.http.Cookie;
import java.time.Instant;
import java.util.List;
import java.util.stream.Stream;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.test.web.servlet.MvcResult;

/** Accounts and cookies for the tests that need people other than the owner. */
final class Accounts {

    private Accounts() {}

    static long now() {
        return Instant.now().getEpochSecond();
    }

    /** The owner's cookie (v1), as a sign-in mints it. */
    static Cookie owner() {
        return new Cookie(SsoCookie.NAME,
                SsoCookie.mint(TestLogin.SSO_KEY, TestLogin.USERNAME, now() + SsoCookie.MAX_AGE_SECONDS));
    }

    /** Someone else's cookie (v2), issued now, as a sign-in mints it. */
    static Cookie user(String name) {
        return new Cookie(SsoCookie.NAME,
                SsoCookie.mintUser(TestLogin.SSO_KEY, name, now() + SsoCookie.MAX_AGE_SECONDS));
    }

    /**
     * Removes every account, so tests that share one Spring context (instead of a fresh one per test)
     * each start from an empty user table: a context start per test was most of the build. Sign-in
     * throttles are not reset; those tests use their own addresses and stay below every limit.
     */
    static void removeAll(UserStore store) {
        for (UserStore.User u : store.all()) store.delete(u.username());
        if (!store.all().isEmpty()) throw new AssertionError("accounts left over");
    }

    /** An account made a little while ago, with a peppered Argon2id hash and {@code role} (null for none). */
    static void add(UserStore store, Passwords passwords, String name, String password, String role) {
        addWithHash(store, name, passwords.encode(password), role);
    }

    /** As {@link #add}, but with an old-style bcrypt hash: cheap to check, and due for an upgrade. */
    static void addBcrypt(UserStore store, String name, String password, String role) {
        addWithHash(store, name, new BCryptPasswordEncoder(4).encode(password), role);
    }

    private static void addWithHash(UserStore store, String name, String hash, String role) {
        if (!store.create(name, hash, now() - 10)) throw new AssertionError("account already there: " + name);
        if (role != null) give(store, name, role);
    }

    /** Exactly these roles from now on, each for good; none takes them all away. */
    static void give(UserStore store, String name, String... roles) {
        hold(store, name, Stream.of(roles).map(r -> new UserStore.Held(r, null)).toArray(UserStore.Held[]::new));
    }

    /** Exactly these roles from now on, each with its own end. */
    static void hold(UserStore store, String name, UserStore.Held... roles) {
        if (store.changeRoles(name, held -> List.of(roles)) != UserStore.Change.DONE) {
            throw new AssertionError("roles not changed: " + name);
        }
    }

    /** The names of the roles an account holds, as stored. */
    static List<String> roles(UserStore store, String name) {
        return store.find(name).orElseThrow().roles().stream().map(UserStore.Held::role).sorted().toList();
    }

    /** The osmosis_sso value a response sets, or null when it sets none. */
    static String ssoSet(MvcResult r) {
        for (String h : r.getResponse().getHeaders("Set-Cookie")) {
            if (h.startsWith(SsoCookie.NAME + "=")) return h.substring(SsoCookie.NAME.length() + 1, h.indexOf(';'));
        }
        return null;
    }

    /** The whole Set-Cookie header for osmosis_sso, or null. */
    static String ssoHeader(MvcResult r) {
        for (String h : r.getResponse().getHeaders("Set-Cookie")) {
            if (h.startsWith(SsoCookie.NAME + "=")) return h;
        }
        return null;
    }
}
