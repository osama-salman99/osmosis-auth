package eu.osmosis.auth;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The shared single-sign-on cookie. Copied verbatim from crawler-core's SsoCookie so the wire format
 * stays byte-identical across every *.example.test admin surface (also mirrored in vps-health's
 * sso.go and remote-control-server's server.py):
 *
 * <pre>
 *   value = base64url( "&lt;user&gt;:&lt;exp&gt;:&lt;sig&gt;" )
 *   sig   = lowercase-hex HMAC-SHA256( key = SSO_SIGNING_KEY, msg = "&lt;user&gt;:&lt;exp&gt;" )
 * </pre>
 */
public final class SsoCookie {

    public static final String NAME = "osmosis_sso";
    public static final String DOMAIN = ".example.test";
    public static final int MAX_AGE_SECONDS = 90 * 24 * 60 * 60;

    private SsoCookie() {}

    private static String sign(String key, String payload) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key.getBytes(StandardCharsets.UTF_8), "HmacSHA256"));
            return HexFormat.of().formatHex(mac.doFinal(payload.getBytes(StandardCharsets.UTF_8)));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
        }
    }

    public static String mint(String key, String user, long exp) {
        String payload = user + ":" + exp;
        String raw = payload + ":" + sign(key, payload);
        return Base64.getUrlEncoder().encodeToString(raw.getBytes(StandardCharsets.UTF_8));
    }

    public static boolean valid(String key, String cookie, long now) {
        if (key == null || key.isEmpty() || cookie == null || cookie.isEmpty()) return false;
        String raw;
        try {
            raw = new String(Base64.getUrlDecoder().decode(cookie), StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return false;
        }
        int i2 = raw.lastIndexOf(':');
        if (i2 < 0) return false;
        int i1 = raw.lastIndexOf(':', i2 - 1);
        if (i1 < 0) return false;
        String payload = raw.substring(0, i2); // "<user>:<exp>"
        if (!constantTimeEquals(raw.substring(i2 + 1), sign(key, payload))) return false;
        try {
            return Long.parseLong(raw.substring(i1 + 1, i2)) > now;
        } catch (NumberFormatException e) {
            return false;
        }
    }

    private static boolean constantTimeEquals(String a, String b) {
        byte[] x = a.getBytes(StandardCharsets.UTF_8);
        byte[] y = b.getBytes(StandardCharsets.UTF_8);
        if (x.length != y.length) return false;
        int r = 0;
        for (int i = 0; i < x.length; i++) r |= x[i] ^ y[i];
        return r == 0;
    }
}
