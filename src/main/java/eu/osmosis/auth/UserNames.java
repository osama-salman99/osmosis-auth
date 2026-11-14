package eu.osmosis.auth;

import java.util.Locale;
import java.util.Set;
import java.util.regex.Pattern;

/** What a username may be. Names are kept lower-case, so "Alice" and "alice" are one account. */
final class UserNames {

    private static final Pattern VALID = Pattern.compile("[a-z0-9][a-z0-9._-]{2,31}");

    // Names that would look official, or like the owner, to whoever reads them on the dashboard.
    static final Set<String> RESERVED = Set.of(
            "osmosis", "admin", "administrator", "root", "system", "guest", "auth", "support", "owner",
            "null", "undefined", "none", "nobody", "anonymous", "everyone", "staff", "superuser", "sudo",
            "api", "www", "mail", "postmaster", "help", "info", "security", "login", "logout", "signup",
            "register", "me", "user", "users", "account", "accounts", "coder", "session", "health", "deploy");

    private UserNames() {}

    /** A typed name as it is looked up and stored: trimmed, lower-case, never longer than 64. */
    static String normalize(String typed) {
        if (typed == null) return "";
        String n = typed.trim().toLowerCase(Locale.ROOT);
        return n.length() > 64 ? n.substring(0, 64) : n;
    }

    /** 3 to 32 of a-z, 0-9, dot, dash, underscore, starting with a letter or digit. */
    static boolean wellFormed(String name) {
        return name != null && VALID.matcher(name).matches();
    }

    /** True for a name nobody may sign up with. */
    static boolean reserved(String name, String owner) {
        return RESERVED.contains(name) || (owner != null && name.equals(owner.toLowerCase(Locale.ROOT)));
    }

    /** 8 to 128 characters. */
    static boolean passwordAcceptable(String password) {
        if (password == null) return false;
        int n = password.codePointCount(0, password.length());
        return n >= 8 && n <= 128;
    }
}
