package eu.osmosis.auth;

import java.nio.charset.StandardCharsets;
import java.time.Duration;
import java.util.Base64;
import java.util.UUID;
import java.util.concurrent.Semaphore;
import java.util.concurrent.TimeUnit;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;
import org.springframework.beans.factory.annotation.Autowired;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.security.crypto.argon2.Argon2PasswordEncoder;
import org.springframework.security.crypto.bcrypt.BCryptPasswordEncoder;
import org.springframework.stereotype.Component;

/**
 * Every password check and every new hash, for the owner and for everyone else.
 *
 * <p>New hashes are Argon2id at RFC 9106's second recommended setting (64 MiB, 3 passes, 4 lanes,
 * 16-byte salt, 32-byte hash) over a peppered password: {@code base64(HMAC-SHA256(PASSWORD_PEPPER,
 * password))}. The pepper lives only in the environment, so a copy of the database or of the
 * settings file alone cannot be guessed against. Old bcrypt hashes ({@code $2a$}, {@code $2b$},
 * {@code $2y$}, no pepper) still verify, and the caller replaces them after a correct sign-in.
 *
 * <p>One Argon2id run holds 64 MiB, so at most two run at once; a third waits up to five seconds
 * and is then turned away with {@link Busy} (the caller answers 503).
 */
@Component
public class Passwords {

    static final int SALT_BYTES = 16;
    static final int HASH_BYTES = 32;
    static final int PARALLELISM = 4;
    static final int MEMORY_KIB = 65536;
    static final int ITERATIONS = 3;
    static final int MIN_PEPPER_BYTES = 32;
    static final int MAX_AT_ONCE = 2;
    static final Duration DEFAULT_WAIT = Duration.ofSeconds(5);

    /** Thrown when two hashes are already running and a third waited too long for its turn. */
    public static final class Busy extends RuntimeException {
        Busy() {
            super("password hashing is busy", null, false, false);
        }
    }

    private final Argon2PasswordEncoder argon2;
    private final BCryptPasswordEncoder bcrypt = new BCryptPasswordEncoder();
    private final byte[] pepper;
    private final Semaphore slots = new Semaphore(MAX_AT_ONCE, true);
    private final long waitMs;
    // Unknown names are checked against this, so they cost a full Argon2id run like a real account.
    private final String dummyHash;

    @Autowired
    public Passwords(@Value("${PASSWORD_PEPPER:}") String pepper,
                     // How long a check waits for one of the two slots before the 503.
                     @Value("${osmosis.auth.hash-wait:5s}") Duration wait) {
        this(pepper, wait, MEMORY_KIB, ITERATIONS);
    }

    /**
     * Only for tests that sign in many times and are not about the hash itself: a smaller Argon2id
     * run. Not reachable from any setting; the service always uses the constructor above.
     */
    Passwords(String pepper, Duration wait, int memoryKib, int iterations) {
        byte[] p = pepper == null ? new byte[0] : pepper.getBytes(StandardCharsets.UTF_8);
        if (p.length < MIN_PEPPER_BYTES) {
            // Never says what it was given, only that it is not enough.
            throw new IllegalStateException("PASSWORD_PEPPER is missing or shorter than " + MIN_PEPPER_BYTES
                    + " bytes -- refusing to start; no password can be checked or stored without it. "
                    + "Set it in the service's environment (e.g. openssl rand -hex 32).");
        }
        this.pepper = p;
        this.argon2 = new Argon2PasswordEncoder(SALT_BYTES, HASH_BYTES, PARALLELISM, memoryKib, iterations);
        this.waitMs = wait.toMillis();
        this.dummyHash = argon2.encode(peppered("no-such-account-" + UUID.randomUUID()));
    }

    Passwords(String pepper) {
        this(pepper, DEFAULT_WAIT);
    }

    /** True for a hash this class can check. */
    static boolean isArgon2id(String stored) {
        return stored != null && stored.startsWith("$argon2id$");
    }

    static boolean isBcrypt(String stored) {
        return stored != null
                && (stored.startsWith("$2a$") || stored.startsWith("$2b$") || stored.startsWith("$2y$"));
    }

    /** Whether {@code raw} is the password behind {@code stored}. Anything unrecognised never matches. */
    public boolean matches(String raw, String stored) {
        if (raw == null) return false;
        if (isArgon2id(stored)) {
            return withSlot(() -> argon2.matches(peppered(raw), stored));
        }
        if (isBcrypt(stored)) {
            return withSlot(() -> bcrypt.matches(raw, stored));
        }
        // An empty or unreadable stored hash: still pay a full check, so it looks like any other miss.
        burn(raw);
        return false;
    }

    /** A full Argon2id check that always fails, for a name that has no account. */
    public void burn(String raw) {
        withSlot(() -> argon2.matches(peppered(raw == null ? "" : raw), dummyHash));
    }

    /** A new peppered Argon2id hash of {@code raw}. */
    public String encode(String raw) {
        return withSlot(() -> argon2.encode(peppered(raw)));
    }

    /** True when a stored hash should be replaced at the next correct sign-in. */
    public boolean needsUpgrade(String stored) {
        if (!isArgon2id(stored)) return true;
        try {
            return argon2.upgradeEncoding(stored);
        } catch (RuntimeException e) {
            return true;
        }
    }

    /**
     * The six digits a sign-up shows, which the person gives the owner so the owner knows whose request
     * it is. Made from the name and the password typed, so asking again shows the same code, and someone
     * who took another person's name first has a different one. Keyed by the pepper: a copy of the
     * database says nothing about the password behind a code.
     */
    public String signupCode(String name, String password) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(pepper, "HmacSHA256"));
            byte[] key = mac.doFinal("osmosis-signup-code".getBytes(StandardCharsets.UTF_8));
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            byte[] h = mac.doFinal((name + "\n" + password).getBytes(StandardCharsets.UTF_8));
            long n = java.nio.ByteBuffer.wrap(h).getLong() >>> 1;
            return String.format("%06d", n % 1_000_000);
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
        }
    }

    // base64(HMAC-SHA256(pepper, password)): the input Argon2id actually sees.
    String peppered(String raw) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(pepper, "HmacSHA256"));
            return Base64.getEncoder().encodeToString(mac.doFinal(raw.getBytes(StandardCharsets.UTF_8)));
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
        }
    }

    private <T> T withSlot(java.util.function.Supplier<T> work) {
        boolean got;
        try {
            got = slots.tryAcquire(waitMs, TimeUnit.MILLISECONDS);
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            throw new Busy();
        }
        if (!got) throw new Busy();
        try {
            return work.get();
        } finally {
            slots.release();
        }
    }

    /** For the tests: hold every slot, as two long-running hashes would. */
    void holdAllSlots() throws InterruptedException {
        slots.acquire(MAX_AT_ONCE);
    }

    void releaseAllSlots() {
        slots.release(MAX_AT_ONCE);
    }
}
