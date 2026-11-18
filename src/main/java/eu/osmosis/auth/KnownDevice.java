package eu.osmosis.auth;

import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The "this device has signed in before" mark that lets the real user past {@link AccountThrottle}.
 * It is set on every correct login, kept on logout, and lives on the login page's own host only.
 *
 * <pre>
 *   value = base64url( "&lt;exp&gt;:&lt;sig&gt;" )
 *   sig   = lowercase-hex HMAC-SHA256( key = HMAC-SHA256(SSO_SIGNING_KEY, "known-device"), msg = "&lt;exp&gt;" )
 * </pre>
 * The key is derived, not the signing key itself, so this cookie can never pass as a login cookie.
 *
 * <p>That mark is the owner's. Anyone else who signs in gets {@link #USER_NAME} instead, which
 * names the account it was earned on and only ever excuses that account: a guest's device must not
 * be let past the cap on guesses at the owner's password.
 * <pre>
 *   value = base64url( "&lt;user&gt;:&lt;exp&gt;:&lt;sig&gt;" )
 *   sig   = lowercase-hex HMAC-SHA256( key = HMAC-SHA256(SSO_SIGNING_KEY, "known-device-user"), msg = "&lt;user&gt;:&lt;exp&gt;" )
 * </pre>
 */
public final class KnownDevice {

    public static final String NAME = "osmosis_device";
    public static final String USER_NAME = "osmosis_device_user";
    // Chrome keeps a cookie at most 400 days; each login renews it.
    public static final int MAX_AGE_SECONDS = 400 * 24 * 60 * 60;

    private KnownDevice() {}

    public static String mint(String ssoKey, long exp) {
        String raw = exp + ":" + sign(ssoKey, Long.toString(exp));
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    public static boolean valid(String ssoKey, String value, long now) {
        if (value == null || value.isBlank()) return false;
        try {
            String raw = new String(Base64.getUrlDecoder().decode(value.trim()), StandardCharsets.UTF_8);
            int colon = raw.indexOf(':');
            if (colon <= 0) return false;
            String exp = raw.substring(0, colon);
            byte[] want = sign(ssoKey, exp).getBytes(StandardCharsets.UTF_8);
            byte[] got = raw.substring(colon + 1).getBytes(StandardCharsets.UTF_8);
            return MessageDigest.isEqual(want, got) && Long.parseLong(exp) > now;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /** A mark for the account {@code user} (never the owner). */
    public static String mintFor(String ssoKey, String user, long exp) {
        String payload = user + ":" + exp;
        String raw = payload + ":" + signUser(ssoKey, payload);
        return Base64.getUrlEncoder().withoutPadding().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    /** True when {@code value} is an unexpired mark earned on the account {@code user}. */
    public static boolean validFor(String ssoKey, String value, String user, long now) {
        if (value == null || value.isBlank() || user == null) return false;
        try {
            String raw = new String(Base64.getUrlDecoder().decode(value.trim()), StandardCharsets.UTF_8);
            int i2 = raw.lastIndexOf(':');
            if (i2 <= 0) return false;
            int i1 = raw.lastIndexOf(':', i2 - 1);
            if (i1 <= 0) return false;
            String payload = raw.substring(0, i2);
            byte[] want = signUser(ssoKey, payload).getBytes(StandardCharsets.UTF_8);
            byte[] got = raw.substring(i2 + 1).getBytes(StandardCharsets.UTF_8);
            return MessageDigest.isEqual(want, got)
                    && raw.substring(0, i1).equals(user)
                    && Long.parseLong(raw.substring(i1 + 1, i2)) > now;
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * The account a valid, unexpired {@link #USER_NAME} mark was earned on, or null. The sign-in page
     * fills the name in from it, so a device sees only the name it signed in with itself.
     */
    public static String userOf(String ssoKey, String value, long now) {
        if (value == null || value.isBlank()) return null;
        try {
            String raw = new String(Base64.getUrlDecoder().decode(value.trim()), StandardCharsets.UTF_8);
            int i2 = raw.lastIndexOf(':');
            int i1 = i2 <= 0 ? -1 : raw.lastIndexOf(':', i2 - 1);
            if (i1 <= 0) return null;
            String user = raw.substring(0, i1);
            return validFor(ssoKey, value, user, now) ? user : null;
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private static String signUser(String ssoKey, String msg) {
        return HexFormat.of().formatHex(hmac(hmac(ssoKey.getBytes(StandardCharsets.UTF_8), "known-device-user"), msg));
    }

    private static String sign(String ssoKey, String msg) {
        return HexFormat.of().formatHex(hmac(hmac(ssoKey.getBytes(StandardCharsets.UTF_8), "known-device"), msg));
    }

    private static byte[] hmac(byte[] key, String msg) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(msg.getBytes(StandardCharsets.UTF_8));
        } catch (java.security.GeneralSecurityException e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
        }
    }
}
