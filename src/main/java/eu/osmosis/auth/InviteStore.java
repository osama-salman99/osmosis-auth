package eu.osmosis.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.time.Duration;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Optional;
import java.util.function.BooleanSupplier;
import java.util.function.Supplier;
import java.util.regex.Pattern;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.dao.DataAccessException;
import org.springframework.jdbc.core.simple.JdbcClient;
import org.springframework.stereotype.Component;
import org.springframework.transaction.TransactionException;
import org.springframework.transaction.support.TransactionTemplate;

/**
 * The invites the owner has handed out: nobody asks for an account without one. Each works once, for a week.
 * Only a hash of an invite is kept, so the database (or a backup of it) holds no working link, and one that is
 * used is gone. In the same PostgreSQL database as the accounts; the table is made on first use. Any database
 * failure comes out as {@link UserStore.Unavailable}.
 */
@Component
public class InviteStore {

    private static final Logger log = LoggerFactory.getLogger(InviteStore.class);

    static final Duration GOOD_FOR = Duration.ofDays(7);

    static final String SCHEMA = """
            CREATE TABLE IF NOT EXISTS signup_invites (
                invite_hash text PRIMARY KEY,
                expires_at bigint NOT NULL
            )""";

    // 16 random bytes, web-safe base64. Anything else is turned away before the database is asked.
    private static final Pattern SHAPE = Pattern.compile("[A-Za-z0-9_-]{22}");

    private final SecureRandom random = new SecureRandom();
    private final JdbcClient jdbc;
    private final TransactionTemplate together;
    private volatile boolean ready;

    public InviteStore(JdbcClient jdbc, TransactionTemplate together) {
        this.jdbc = jdbc;
        this.together = together;
    }

    static boolean wellFormed(String invite) {
        return invite != null && SHAPE.matcher(invite).matches();
    }

    /** A new invite, good for a week from {@code now} (epoch seconds). Those that ran out are cleared away. */
    public String make(long now) {
        byte[] b = new byte[16];
        random.nextBytes(b);
        String invite = Base64.getUrlEncoder().withoutPadding().encodeToString(b);
        run("make invite", () -> {
            jdbc.sql("DELETE FROM signup_invites WHERE expires_at <= ?").param(now).update();
            return jdbc.sql("INSERT INTO signup_invites (invite_hash, expires_at) VALUES (?, ?)")
                    .params(hash(invite), now + GOOD_FOR.toSeconds())
                    .update();
        });
        return invite;
    }

    /** True while this invite can still be used. Asking does not use it up. */
    public boolean open(String invite, long now) {
        return wellFormed(invite) && run("check invite", () ->
                jdbc.sql("SELECT COUNT(*) FROM signup_invites WHERE invite_hash = ? AND expires_at > ?")
                        .params(hash(invite), now)
                        .query(Integer.class)
                        .single()) == 1;
    }

    /**
     * Uses the invite up and does {@code work}, both or neither: if the database fails on the way, the invite is
     * still good. Of two uses at the same moment one gets it. Empty when the invite was not open (and nothing was
     * done), else what the work answered.
     */
    public Optional<Boolean> use(String invite, long now, BooleanSupplier work) {
        if (!wellFormed(invite)) return Optional.empty();
        return run("use invite", () -> together.execute(tx -> {
            int used = jdbc.sql("DELETE FROM signup_invites WHERE invite_hash = ? AND expires_at > ?")
                    .params(hash(invite), now)
                    .update();
            return used == 1 ? Optional.of(work.getAsBoolean()) : Optional.<Boolean>empty();
        }));
    }

    private <T> T run(String what, Supplier<T> work) {
        try {
            if (!ready) {
                jdbc.sql(SCHEMA).update();
                ready = true;
            }
            return work.get();
        } catch (DataAccessException | TransactionException | IllegalStateException e) {
            log.warn("Invite database: {} failed ({})", what, e.getClass().getSimpleName());
            throw new UserStore.Unavailable(what);
        }
    }

    static String hash(String invite) {
        try {
            return HexFormat.of().formatHex(MessageDigest.getInstance("SHA-256")
                    .digest(invite.getBytes(StandardCharsets.UTF_8)));
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }
}
