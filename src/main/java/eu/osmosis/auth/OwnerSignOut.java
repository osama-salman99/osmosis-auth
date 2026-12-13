package eu.osmosis.auth;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.NoSuchFileException;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The owner's "sign out everywhere": the moment before which no owner cookie counts. Kept in a small file,
 * not the database, so the owner still signs in, and a lost device still stays out, while the database is
 * down. Both copies of the app read the same file, each at most a second late.
 */
@Component
public class OwnerSignOut {

    private static final Logger log = LoggerFactory.getLogger(OwnerSignOut.class);
    private static final long RECHECK_MILLIS = 1000;

    private final Path file;
    private volatile long cutoff;
    private volatile long checkedAt;
    private volatile boolean warned;

    public OwnerSignOut(@Value("${osmosis.auth.owner-sign-out-file:/var/lib/osmosis-auth/owner-signed-out-before}") String file) {
        this.file = Path.of(file);
        this.cutoff = read(0);
        this.checkedAt = System.currentTimeMillis();
    }

    /** Owner cookies made at or before this second (epoch seconds) count no more; 0 when never used. */
    public long cutoff() {
        long t = System.currentTimeMillis();
        if (t - checkedAt >= RECHECK_MILLIS) reread();
        return cutoff;
    }

    /** Reads the file now rather than up to a second later. */
    void reread() {
        checkedAt = System.currentTimeMillis();
        cutoff = read(cutoff);
    }

    /**
     * Ends every owner cookie made before {@code now}; one made in this very second, such as the one handed
     * back to the device that asked, still counts.
     */
    public synchronized void signOutEverywhere(long now) throws IOException {
        long value = Math.max(cutoff(), now - 1);
        Path dir = file.toAbsolutePath().getParent();
        if (!Files.isDirectory(dir)) {
            Files.createDirectories(dir, PosixFilePermissions.asFileAttribute(PosixFilePermissions.fromString("rwx------")));
        }
        Path tmp = Files.createTempFile(dir, ".owner-signed-out-before", ".tmp");
        try {
            Files.writeString(tmp, Long.toString(value) + "\n", StandardCharsets.US_ASCII);
            Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        } finally {
            Files.deleteIfExists(tmp);
        }
        cutoff = value;
        checkedAt = System.currentTimeMillis();
    }

    // No file: never used, or deleted on purpose to undo it. A file that can't be read keeps the last value
    // seen, so a glitch never lets old cookies back in.
    private long read(long fallback) {
        try {
            long v = Long.parseLong(Files.readString(file, StandardCharsets.US_ASCII).trim());
            warned = false;
            return v;
        } catch (NoSuchFileException e) {
            return 0;
        } catch (IOException | NumberFormatException e) {
            if (!warned) log.warn("Can't read the owner's sign-out time ({}); keeping the last one", e.getClass().getSimpleName());
            warned = true;
            return fallback;
        }
    }
}
