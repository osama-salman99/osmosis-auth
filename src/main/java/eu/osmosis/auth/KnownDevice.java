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
 */
public final class KnownDevice {

    public static final String NAME = "osmosis_device";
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
