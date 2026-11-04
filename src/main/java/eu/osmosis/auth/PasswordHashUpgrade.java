package eu.osmosis.auth;

import java.io.IOException;
import java.nio.charset.StandardCharsets;
import java.nio.file.Files;
import java.nio.file.Path;
import java.nio.file.StandardCopyOption;
import java.nio.file.attribute.PosixFilePermissions;
import java.time.LocalDateTime;
import java.time.format.DateTimeFormatter;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Moves the stored password hash to a stronger bcrypt setting. A hash can only be remade from the
 * password itself, and the one moment this service sees it is a correct sign-in, so that is when
 * it happens. The new hash replaces the {@code ADMIN_PASSWORD_HASH=} line in the settings file
 * the service is started from, so it survives restarts; the old file is kept beside it.
 */
final class PasswordHashUpgrade {

    private static final Pattern LINE = Pattern.compile("(?m)^ADMIN_PASSWORD_HASH=(.*)$");

    private PasswordHashUpgrade() {}

    /** The strength (cost) written into a "$2a$10$..." hash, or 10 when it can't be read. */
    static int strength(String hash) {
        try {
            String[] parts = hash.split("\\$");
            if (parts.length >= 3) return Integer.parseInt(parts[2]);
        } catch (RuntimeException ignored) {
            // fall through to the encoder default
        }
        return 10;
    }

    /**
     * Writes {@code newHash} in place of the hash line in {@code file}, keeping any quotes around
     * it and every other line as it was. Returns false (and writes nothing) when there is no such
     * line. The file is replaced in one step and keeps owner-only permissions.
     */
    static boolean save(Path file, String newHash) throws IOException {
        String text = Files.readString(file, StandardCharsets.UTF_8);
        Matcher m = LINE.matcher(text);
        if (!m.find()) return false;
        String old = m.group(1);
        String quote = old.startsWith("'") ? "'" : old.startsWith("\"") ? "\"" : "";
        String updated = text.substring(0, m.start(1)) + quote + newHash + quote + text.substring(m.end(1));

        String stamp = LocalDateTime.now().format(DateTimeFormatter.ofPattern("yyyyMMdd-HHmmss"));
        Files.copy(file, file.resolveSibling(file.getFileName() + ".bak-" + stamp),
                StandardCopyOption.COPY_ATTRIBUTES, StandardCopyOption.REPLACE_EXISTING);
        Path tmp = file.resolveSibling(file.getFileName() + ".new");
        Files.writeString(tmp, updated, StandardCharsets.UTF_8);
        try {
            Files.setPosixFilePermissions(tmp, PosixFilePermissions.fromString("rw-------"));
        } catch (UnsupportedOperationException ignored) {
            // not a POSIX file system: nothing to tighten
        }
        Files.move(tmp, file, StandardCopyOption.REPLACE_EXISTING, StandardCopyOption.ATOMIC_MOVE);
        return true;
    }
}
