package eu.osmosis.auth;

import java.util.List;
import java.util.Optional;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * Every account other than the owner's, in one PostgreSQL table. The owner is never in it: the
 * owner lives in the environment and signs in with this database down.
 *
 * <p>The table is made by the app itself the first time the database answers. If it does not
 * answer at start-up the app starts anyway and a background thread keeps trying every 15 seconds;
 * every call here also tries once more first. Any database failure comes out as
 * {@link Unavailable}, and only its exception class is ever logged: a database message can quote
 * the row it choked on, hash included.
 */
@Component
public class UserStore {

    private static final Logger log = LoggerFactory.getLogger(UserStore.class);

    static final String SCHEMA = """
            CREATE TABLE IF NOT EXISTS users (
                username text PRIMARY KEY,
                password_hash text NOT NULL,
                role text NULL,
                created_at bigint NOT NULL,
                last_sign_in bigint NULL,
                sessions_valid_after bigint NOT NULL
            )""";

    /**
     * Added later: when a role stops counting (epoch seconds), or null for no end. Added to a
     * table that already has rows, so it has to allow nothing in it.
     */
    static final String ROLE_UNTIL = "ALTER TABLE users ADD COLUMN IF NOT EXISTS role_until bigint NULL";

    /** Added later too: the code shown at sign-up ({@link Passwords#signupCode}); null for older accounts. */
    static final String SIGNUP_CODE = "ALTER TABLE users ADD COLUMN IF NOT EXISTS signup_code text NULL";

    private static final String COLUMNS =
            "username, password_hash, role, created_at, last_sign_in, sessions_valid_after, role_until, signup_code";

    /** One account. Times are epoch seconds; {@code roleUntil} is when the role stops counting (null: never). */
    public record User(String username, String passwordHash, String role, long createdAt,
                       Long lastSignIn, long sessionsValidAfter, Long roleUntil, String signupCode) {

        /** True when a role was given for a while and that while is over. */
        public boolean roleEnded(long now) {
            return roleUntil != null && roleUntil <= now;
        }

        @Override
        public String toString() {
            // Never the hash, wherever a record ends up printed.
            return "User[" + username + "]";
        }
    }

    /** The database did not answer, or refused the statement. */
    public static final class Unavailable extends RuntimeException {
        Unavailable(String what) {
            super(what, null, false, false);
        }
    }

    private final JdbcClient jdbc;
    private volatile boolean ready;

    public UserStore(JdbcClient jdbc) {
        this.jdbc = jdbc;
        Thread t = new Thread(this::keepTrying, "user-store-schema");
        t.setDaemon(true);
        t.start();
    }

    private void keepTrying() {
        while (!ready) {
            if (tryEnsureSchema()) return;
            try {
                Thread.sleep(15_000);
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    private boolean tryEnsureSchema() {
        try {
            jdbc.sql(SCHEMA).update();
            jdbc.sql(ROLE_UNTIL).update();
            jdbc.sql(SIGNUP_CODE).update();
            if (!ready) log.info("User table ready");
            ready = true;
            return true;
        } catch (DataAccessException | IllegalStateException e) {
            log.warn("User database not reachable yet ({}); the owner can still sign in, everyone else waits",
                    e.getClass().getSimpleName());
            return false;
        }
    }

    private void ensureReady() {
        if (!ready && !tryEnsureSchema()) throw new Unavailable("user database unreachable");
    }

    private <T> T run(String what, java.util.function.Supplier<T> work) {
        ensureReady();
        try {
            return work.get();
        } catch (DataAccessException | IllegalStateException e) {
            log.warn("User database: {} failed ({})", what, e.getClass().getSimpleName());
            throw new Unavailable(what);
        }
    }

    public Optional<User> find(String username) {
        return run("find", () -> jdbc.sql("SELECT " + COLUMNS + " FROM users WHERE username = ?")
                .param(username)
                .query(UserStore::row)
                .optional());
    }

    public List<User> all() {
        return run("list", () -> jdbc.sql("SELECT " + COLUMNS + " FROM users ORDER BY created_at, username")
                .query(UserStore::row)
                .list());
    }

    /** A new account with no role. False when the name is already taken. */
    public boolean create(String username, String passwordHash, long now) {
        return create(username, passwordHash, now, null);
    }

    /** As above, with the code its owner was shown at sign-up. */
    public boolean create(String username, String passwordHash, long now, String signupCode) {
        // A taken name is not an error to the database: PostgreSQL would undo the used-up invite with it, and an
        // invite that survives would tell the asker that the name is taken.
        return run("create", () -> jdbc.sql("INSERT INTO users (username, password_hash, role, created_at, "
                        + "last_sign_in, sessions_valid_after, signup_code) VALUES (?, ?, NULL, ?, NULL, ?, ?) "
                        + "ON CONFLICT DO NOTHING")
                .params(username, passwordHash, now, now, signupCode)
                .update()) == 1;
    }

    /** How many accounts are waiting for the owner to give them a role. */
    public int countWaiting() {
        return run("count", () -> jdbc.sql("SELECT COUNT(*) FROM users WHERE role IS NULL")
                .query(Integer.class)
                .single());
    }

    /** Replaces a hash, but only if it is still the one that was just checked. */
    public void replaceHash(String username, String oldHash, String newHash) {
        run("rehash", () -> jdbc.sql("UPDATE users SET password_hash = ? WHERE username = ? AND password_hash = ?")
                .params(newHash, username, oldHash)
                .update());
    }

    public void recordSignIn(String username, long now) {
        run("sign-in", () -> jdbc.sql("UPDATE users SET last_sign_in = ? WHERE username = ?")
                .params(now, username)
                .update());
    }

    /** A role for good. False when there is no such account. */
    public boolean setRole(String username, String role) {
        return setRole(username, role, null);
    }

    /** A role until {@code until} (epoch seconds; null for good, and always null with no role). False when there is no such account. */
    public boolean setRole(String username, String role, Long until) {
        Long end = role == null ? null : until;
        return run("role", () -> jdbc.sql("UPDATE users SET role = ?, role_until = ? WHERE username = ?")
                .params(role, end, username)
                .update()) == 1;
    }

    /** Every cookie made for this account up to now stops working. False when there is no such account. */
    public boolean signOutEverywhere(String username, long now) {
        return run("sign-out", () -> jdbc.sql("UPDATE users SET sessions_valid_after = ? WHERE username = ?")
                .params(now, username)
                .update()) == 1;
    }

    /** False when there is no such account. */
    public boolean delete(String username) {
        return run("delete", () -> jdbc.sql("DELETE FROM users WHERE username = ?")
                .param(username)
                .update()) == 1;
    }

    private static User row(java.sql.ResultSet rs, int n) throws java.sql.SQLException {
        long lastSignIn = rs.getLong("last_sign_in");
        Long last = rs.wasNull() ? null : lastSignIn;
        long roleUntil = rs.getLong("role_until");
        Long until = rs.wasNull() ? null : roleUntil;
        return new User(rs.getString("username"), rs.getString("password_hash"), rs.getString("role"),
                rs.getLong("created_at"), last, rs.getLong("sessions_valid_after"), until, rs.getString("signup_code"));
    }
}
