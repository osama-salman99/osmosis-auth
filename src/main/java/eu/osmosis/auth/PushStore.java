package eu.osmosis.auth;

import java.time.Instant;
import java.util.List;
import java.util.Optional;
import java.util.function.Supplier;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.dao.DuplicateKeyException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * The owner's phones that get Admin's notifications, and Admin's own signing key for them, in the same
 * PostgreSQL database as the accounts. The tables are made on first use. Any database failure comes out as
 * {@link UserStore.Unavailable}, and only its exception class is logged: a database message could quote a row.
 */
@Component
public class PushStore {

    private static final Logger log = LoggerFactory.getLogger(PushStore.class);

    static final String PHONES = """
            CREATE TABLE IF NOT EXISTS push_phones (
                endpoint text PRIMARY KEY,
                p256dh text NOT NULL,
                auth text NOT NULL,
                added_at bigint NOT NULL
            )""";

    /** One row: both copies of the app must sign with the same key, so it is made once and then only read. */
    static final String KEY = """
            CREATE TABLE IF NOT EXISTS push_key (
                id int PRIMARY KEY,
                private_key text NOT NULL,
                public_key text NOT NULL
            )""";

    /** A phone signed up for notifications, as its browser described it. */
    public record Phone(String endpoint, String p256dh, String auth) {
        @Override
        public String toString() {
            return "Phone[" + java.net.URI.create(endpoint).getHost() + "]";
        }
    }

    /** The signing key, both halves, as web-safe base64. */
    public record Key(String privateKey, String publicKey) {
        @Override
        public String toString() {
            return "Key[...]";
        }
    }

    private final JdbcClient jdbc;
    private volatile boolean ready;

    public PushStore(JdbcClient jdbc) {
        this.jdbc = jdbc;
    }

    private <T> T run(String what, Supplier<T> work) {
        try {
            if (!ready) {
                jdbc.sql(PHONES).update();
                jdbc.sql(KEY).update();
                ready = true;
            }
            return work.get();
        } catch (DuplicateKeyException e) {
            throw e;
        } catch (DataAccessException | IllegalStateException e) {
            log.warn("Push database: {} failed ({})", what, e.getClass().getSimpleName());
            throw new UserStore.Unavailable(what);
        }
    }

    public Optional<Key> key() {
        return run("read key", () -> jdbc.sql("SELECT private_key, public_key FROM push_key WHERE id = 1")
                .query((rs, n) -> new Key(rs.getString(1), rs.getString(2)))
                .optional());
    }

    /** Keeps this key unless one is there already, and returns the one that is kept. */
    public Key keepKey(Key key) {
        try {
            run("keep key", () -> jdbc.sql("INSERT INTO push_key (id, private_key, public_key) VALUES (1, ?, ?)")
                    .params(key.privateKey(), key.publicKey()).update());
        } catch (DuplicateKeyException e) {
            // The other copy made one a moment earlier: use that one.
        }
        return key().orElseThrow(() -> new UserStore.Unavailable("key"));
    }

    public List<Phone> phones() {
        return run("list phones", () -> jdbc.sql("SELECT endpoint, p256dh, auth FROM push_phones ORDER BY added_at")
                .query((rs, n) -> new Phone(rs.getString(1), rs.getString(2), rs.getString(3)))
                .list());
    }

    /** Keeps the phone. True when it is new, or signed up again with new keys (so it has not heard from Admin yet). */
    public boolean keep(Phone phone) {
        return run("keep phone", () -> {
            Optional<Phone> was = jdbc.sql("SELECT endpoint, p256dh, auth FROM push_phones WHERE endpoint = ?")
                    .param(phone.endpoint())
                    .query((rs, n) -> new Phone(rs.getString(1), rs.getString(2), rs.getString(3)))
                    .optional();
            if (was.isPresent() && was.get().equals(phone)) return false;
            jdbc.sql("DELETE FROM push_phones WHERE endpoint = ?").param(phone.endpoint()).update();
            try {
                jdbc.sql("INSERT INTO push_phones (endpoint, p256dh, auth, added_at) VALUES (?, ?, ?, ?)")
                        .params(phone.endpoint(), phone.p256dh(), phone.auth(), Instant.now().getEpochSecond())
                        .update();
            } catch (DuplicateKeyException e) {
                return false;   // the same phone, signing up twice at once
            }
            return true;
        });
    }

    public void forget(Phone phone) {
        run("forget phone", () -> jdbc.sql("DELETE FROM push_phones WHERE endpoint = ?").param(phone.endpoint()).update());
    }
}
