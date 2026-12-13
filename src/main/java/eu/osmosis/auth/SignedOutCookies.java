package eu.osmosis.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.time.Instant;
import java.util.HexFormat;
import java.util.List;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;

/**
 * Cookies someone signed out with. A login cookie carries no session of its own, so clearing it in the
 * browser left a copy (a backup, another app's cache, a stolen phone) working for its full 90 days. Signing
 * out now lists the cookie here, and {@link Access} refuses a listed cookie, the owner's included.
 *
 * <p>Only the cookie's SHA-256 is kept, with the moment it would have run out anyway; a row is dropped after
 * that. The list lives in PostgreSQL so both copies of the app and every restart see it, and in memory so the
 * owner's check still never waits on the database: the memory copy is filled at start-up and re-read every
 * {@value #REFRESH_SECONDS} seconds. While the database is down, a sign-out still counts in this copy at once
 * and is written down when the database is back.
 */
@Component
public class SignedOutCookies {

    private static final Logger log = LoggerFactory.getLogger(SignedOutCookies.class);

    static final String SCHEMA = """
            CREATE TABLE IF NOT EXISTS signed_out_cookies (
                cookie_hash text PRIMARY KEY,
                expires_at bigint NOT NULL
            )""";

    static final int REFRESH_SECONDS = 30;

    private final JdbcClient jdbc;
    /** Hash -> when that cookie would have run out (epoch seconds). */
    private final Map<String, Long> listed = new ConcurrentHashMap<>();
    /** Sign-outs made while the database was down, still to be written. */
    private final Map<String, Long> unsaved = new ConcurrentHashMap<>();
    private volatile boolean ready;

    public SignedOutCookies(JdbcClient jdbc) {
        this.jdbc = jdbc;
        Thread t = new Thread(this::keepInStep, "signed-out-cookies");
        t.setDaemon(true);
        t.start();
    }

    /** True when someone signed out with exactly this cookie. Never touches the database. */
    public boolean contains(String cookie) {
        if (cookie == null || cookie.isEmpty()) return false;
        Long exp = listed.get(hash(cookie));
        return exp != null && exp > Instant.now().getEpochSecond();
    }

    /** Lists a cookie that runs out at {@code exp}: from now on it signs nobody in, anywhere. */
    public void add(String cookie, long exp) {
        String h = hash(cookie);
        listed.put(h, exp);
        try {
            save(h, exp);
        } catch (DataAccessException | IllegalStateException e) {
            unsaved.put(h, exp);
            log.warn("Signed-out list: saving failed ({}); kept in memory until the database is back",
                    e.getClass().getSimpleName());
        }
    }

    /** Reads the list again now (tests; the background thread does it every few seconds). */
    void refresh() {
        long now = Instant.now().getEpochSecond();
        ensureSchema();
        for (Map.Entry<String, Long> e : List.copyOf(unsaved.entrySet())) {
            save(e.getKey(), e.getValue());
            unsaved.remove(e.getKey());
        }
        jdbc.sql("DELETE FROM signed_out_cookies WHERE expires_at <= ?").param(now).update();
        jdbc.sql("SELECT cookie_hash, expires_at FROM signed_out_cookies")
                .query((rs, n) -> Map.entry(rs.getString(1), rs.getLong(2)))
                .list()
                .forEach(e -> listed.put(e.getKey(), e.getValue()));
        listed.entrySet().removeIf(e -> e.getValue() <= now);
    }

    private void keepInStep() {
        boolean warned = false;
        while (true) {
            try {
                refresh();
                warned = false;
            } catch (DataAccessException | IllegalStateException e) {
                if (!warned) log.warn("Signed-out list: database not reachable ({})", e.getClass().getSimpleName());
                warned = true;
            }
            try {
                Thread.sleep(REFRESH_SECONDS * 1000L);
            } catch (InterruptedException e) {
                return;
            }
        }
    }

    private void ensureSchema() {
        if (ready) return;
        jdbc.sql(SCHEMA).update();
        ready = true;
    }

    private void save(String h, long exp) {
        ensureSchema();
        jdbc.sql("INSERT INTO signed_out_cookies (cookie_hash, expires_at) VALUES (?, ?) "
                        + "ON CONFLICT DO NOTHING")
                .params(h, exp)
                .update();
    }

    static String hash(String cookie) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(cookie.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
