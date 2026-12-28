package eu.osmosis.auth;

import java.util.ArrayList;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.function.UnaryOperator;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * Every account other than the owner's, in PostgreSQL: {@code users}, and {@code user_roles} with the roles
 * each one holds. The owner is never in it: the owner lives in the environment and signs in with this
 * database down.
 *
 * <p>The tables are made by the app itself the first time the database answers. If it does not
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
     * The roles an account holds, each for good or until its own end (epoch seconds). They go with the account:
     * whoever signs up under a removed name later starts with none.
     */
    static final String USER_ROLES = """
            CREATE TABLE user_roles (
                username text NOT NULL REFERENCES users (username) ON DELETE CASCADE,
                role text NOT NULL,
                until bigint NULL,
                PRIMARY KEY (username, role)
            )""";

    /**
     * Until {@code user_roles} an account held one role, in {@code role} and this column. Both are only read once,
     * to fill that table; they are emptied when an account's roles change, so that going back to an older version
     * never brings a role back that was taken away.
     */
    static final String ROLE_UNTIL = "ALTER TABLE users ADD COLUMN IF NOT EXISTS role_until bigint NULL";

    /** Added later too: the code shown at sign-up ({@link Passwords#signupCode}); null for older accounts. */
    static final String SIGNUP_CODE = "ALTER TABLE users ADD COLUMN IF NOT EXISTS signup_code text NULL";

    // One row per role held; an account with none is one row with no role.
    private static final String SELECT = "SELECT u.username, u.password_hash, u.created_at, u.last_sign_in, "
            + "u.sessions_valid_after, u.signup_code, r.role AS held, r.until AS held_until "
            + "FROM users u LEFT JOIN user_roles r ON r.username = u.username ";

    /** A role someone holds, until {@code until} (epoch seconds; null: for good). */
    public record Held(String role, Long until) {

        /** True when it was given for a while and that while is over. */
        public boolean ended(long now) {
            return until != null && until <= now;
        }
    }

    /** One account, with the roles as stored ({@link Access} says which count). Times are epoch seconds. */
    public record User(String username, String passwordHash, List<Held> roles, long createdAt,
                       Long lastSignIn, long sessionsValidAfter, String signupCode) {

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
    private final TransactionTemplate together;
    private volatile boolean ready;

    public UserStore(JdbcClient jdbc, TransactionTemplate together) {
        this.jdbc = jdbc;
        this.together = together;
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
            // Outside the lock: with the database down each caller waits for its own answer, not for everyone's.
            jdbc.sql("SELECT 1").query(Integer.class).single();
            makeTables();
            return true;
        } catch (DataAccessException | TransactionException | IllegalStateException e) {
            log.warn("User database not reachable yet ({}); the owner can still sign in, everyone else waits",
                    e.getClass().getSimpleName());
            return false;
        }
    }

    // One thread at a time: two making the same table at once fail each other.
    private synchronized void makeTables() {
        if (ready) return;
        jdbc.sql(SCHEMA).update();
        jdbc.sql(ROLE_UNTIL).update();
        jdbc.sql(SIGNUP_CODE).update();
        moveRoles();
        log.info("User tables ready");
        ready = true;
    }

    /**
     * Makes {@code user_roles} and moves the one role each account held into it, both or neither, and only the
     * first time: moved again on a later start, it would give back what was taken away since. (A second copy of the
     * app at that same moment fails here, and finds the table on its next try.)
     */
    private void moveRoles() {
        together.executeWithoutResult(tx -> {
            int there = jdbc.sql("SELECT COUNT(*) FROM information_schema.tables "
                    + "WHERE table_schema = CURRENT_SCHEMA AND table_name = 'user_roles'").query(Integer.class).single();
            if (there > 0) return;
            jdbc.sql(USER_ROLES).update();
            int moved = jdbc.sql("INSERT INTO user_roles (username, role, until) "
                    + "SELECT username, role, role_until FROM users WHERE role IS NOT NULL").update();
            log.info("Made the table of roles held; {} moved into it", moved);
        });
    }

    private void ensureReady() {
        if (!ready && !tryEnsureSchema()) throw new Unavailable("user database unreachable");
    }

    private <T> T run(String what, java.util.function.Supplier<T> work) {
        ensureReady();
        try {
            return work.get();
        } catch (DataAccessException | TransactionException | IllegalStateException e) {
            log.warn("User database: {} failed ({})", what, e.getClass().getSimpleName());
            throw new Unavailable(what);
        }
    }

    public Optional<User> find(String username) {
        return run("find", () -> jdbc.sql(SELECT + "WHERE u.username = ?")
                .param(username)
                .query(UserStore::accounts)
                .stream().findFirst());
    }

    public List<User> all() {
        return run("list", () -> jdbc.sql(SELECT + "ORDER BY u.created_at, u.username")
                .query(UserStore::accounts));
    }

    /** A new account with no role. False when the name is already taken. */
    public boolean create(String username, String passwordHash, long now) {
        return create(username, passwordHash, now, null);
    }

    /** As above, with the code its owner was shown at sign-up. */
    public boolean create(String username, String passwordHash, long now, String signupCode) {
        // A taken name is not an error to the database: PostgreSQL would undo the used-up invite with it, and an
        // invite that survives would tell the asker that the name is taken.
        return run("create", () -> jdbc.sql("INSERT INTO users (username, password_hash, created_at, "
                        + "last_sign_in, sessions_valid_after, signup_code) VALUES (?, ?, ?, NULL, ?, ?) "
                        + "ON CONFLICT DO NOTHING")
                .params(username, passwordHash, now, now, signupCode)
                .update()) == 1;
    }

    /** How many accounts are waiting for the owner to give them a role. */
    public int countWaiting() {
        return run("count", () -> jdbc.sql("SELECT COUNT(*) FROM users u "
                        + "WHERE NOT EXISTS (SELECT 1 FROM user_roles r WHERE r.username = u.username)")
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

    /** How a change of roles went. */
    public enum Change { DONE, NO_SUCH_USER, REFUSED }

    /**
     * Gives an account exactly the roles {@code change} makes of the ones it holds now, all or nothing. When that
     * is null nothing changes ({@link Change#REFUSED}). Two changes of one account wait for each other.
     */
    public Change changeRoles(String username, UnaryOperator<List<Held>> change) {
        return run("roles", () -> together.execute(tx -> {
            // Holds the account's row until the end, and says whether there is one.
            if (jdbc.sql("UPDATE users SET role = NULL, role_until = NULL WHERE username = ?")
                    .param(username).update() == 0) return Change.NO_SUCH_USER;
            List<Held> held = jdbc.sql(SELECT + "WHERE u.username = ?").param(username)
                    .query(UserStore::accounts).getFirst().roles();
            List<Held> wanted = change.apply(held);
            if (wanted == null) {
                tx.setRollbackOnly();
                return Change.REFUSED;
            }
            jdbc.sql("DELETE FROM user_roles WHERE username = ?").param(username).update();
            for (Held h : wanted) {
                jdbc.sql("INSERT INTO user_roles (username, role, until) VALUES (?, ?, ?)")
                        .params(username, h.role(), h.until()).update();
            }
            return Change.DONE;
        }));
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

    // The rows of SELECT as accounts, in the order they came.
    private static List<User> accounts(java.sql.ResultSet rs) throws java.sql.SQLException {
        Map<String, User> byName = new LinkedHashMap<>();
        while (rs.next()) {
            String name = rs.getString("username");
            User u = byName.get(name);
            if (u == null) {
                u = new User(name, rs.getString("password_hash"), new ArrayList<>(), rs.getLong("created_at"),
                        number(rs, "last_sign_in"), rs.getLong("sessions_valid_after"), rs.getString("signup_code"));
                byName.put(name, u);
            }
            String role = rs.getString("held");
            if (role != null) u.roles().add(new Held(role, number(rs, "held_until")));
        }
        return List.copyOf(byName.values());
    }

    private static Long number(java.sql.ResultSet rs, String column) throws java.sql.SQLException {
        long n = rs.getLong(column);
        return rs.wasNull() ? null : n;
    }
}
