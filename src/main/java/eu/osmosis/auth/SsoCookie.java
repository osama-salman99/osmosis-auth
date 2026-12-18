package eu.osmosis.auth;

import java.nio.charset.StandardCharsets;
import java.util.Base64;
import java.util.HexFormat;
import java.util.Locale;
import javax.crypto.Mac;
import javax.crypto.spec.SecretKeySpec;

/**
 * The shared single-sign-on cookie. The outer format is auth-core's, byte for byte, so it stays
 * identical across every surface under the domain (also mirrored in vps-health's sso.go and
 * session-controller's server.py):
 *
 * <pre>
 *   value = base64url( "&lt;user&gt;:&lt;exp&gt;:&lt;sig&gt;" )      split on the LAST two colons
 *   v1 (owner only)      sig = hex HMAC-SHA256( key = SSO_SIGNING_KEY, msg = "&lt;user&gt;:&lt;exp&gt;" )
 *   v2 (everyone else)   k2  = HMAC-SHA256( key = SSO_SIGNING_KEY, msg = "osmosis-sso-users-v2" )
 *                        sig = hex HMAC-SHA256( key = k2, msg = "&lt;user&gt;:&lt;exp&gt;" )
 * </pre>
 *
 * A v1 signature counts only for the owner's name and a v2 signature only for any other name, so a
 * service that has not learnt v2 (it computes v1 only) stays owner-only by itself. The owner's
 * cookie is always v1. Issued-at is never stored: it is {@code exp - MAX_AGE_SECONDS}.
 */
public final class SsoCookie {

    public static final String NAME = "osmosis_sso";
    public static final int MAX_AGE_SECONDS = 90 * 24 * 60 * 60;

    private SsoCookie() {}

    // The three helpers below are auth-core's, verbatim: the login sets the cookie and every
    // service behind the wall clears it on logout, so both must agree on its Domain.

    /**
     * The configured site domain, tidied: trimmed, lower-cased, without a leading dot. It must be set
     * ({@code OSMOSIS_AUTH_DOMAIN}): a blank one stops the service rather than guess.
     */
    public static String siteDomain(String configured) {
        String d = configured == null ? "" : configured.trim().toLowerCase(Locale.ROOT);
        while (d.startsWith(".")) d = d.substring(1);
        if (d.isEmpty()) throw new IllegalStateException("OSMOSIS_AUTH_DOMAIN is not set: the domain the apps live under");
        return d;
    }

    /**
     * The {@code Domain} attribute that shares the cookie with every host under {@code domain},
     * written as {@code "; Domain=.<domain>"} so it drops straight into a Set-Cookie header. Empty for
     * {@code localhost}, an IP address or any other name without a dot: browsers refuse a Domain like
     * that, and a cookie without one is already sent to every port on the same host, which is all a
     * local setup needs.
     */
    /** The Set-Cookie header value that hands out {@code value} as the shared cookie. */
    static String setCookieHeader(String value, int maxAge, String siteDomain, boolean secure) {
        String c = NAME + "=" + value + domainAttribute(siteDomain)
                + "; Path=/; Max-Age=" + maxAge + "; HttpOnly; SameSite=Lax";
        return secure ? c + "; Secure" : c;
    }

    public static String domainAttribute(String domain) {
        String d = siteDomain(domain);
        return isHostOnly(d) ? "" : "; Domain=." + d;
    }

    /** True for a name a cookie cannot be shared across: localhost, an IP address, a single label. */
    public static boolean isHostOnly(String domain) {
        String d = siteDomain(domain);
        return !d.contains(".") || d.contains(":") || d.matches("[0-9.]+");
    }

    /** The message the v2 key is derived with. */
    static final String V2_LABEL = "osmosis-sso-users-v2";

    /** Who a valid cookie belongs to, whether that is the owner, and when it runs out. */
    public record Identity(String user, boolean owner, long exp) {
        /** When the cookie was made: it is always minted to last exactly {@link #MAX_AGE_SECONDS}. */
        public long issuedAt() {
            return exp - MAX_AGE_SECONDS;
        }
    }

    private static byte[] hmac(byte[] key, String msg) {
        try {
            Mac mac = Mac.getInstance("HmacSHA256");
            mac.init(new SecretKeySpec(key, "HmacSHA256"));
            return mac.doFinal(msg.getBytes(StandardCharsets.UTF_8));
        } catch (Exception e) {
            throw new IllegalStateException("HMAC-SHA256 unavailable", e);
        }
    }

    /** The v2 signing key: 32 raw bytes derived from the shared key. */
    static byte[] k2(String key) {
        return hmac(key.getBytes(StandardCharsets.UTF_8), V2_LABEL);
    }

    private static String signV1(String key, String payload) {
        return HexFormat.of().formatHex(hmac(key.getBytes(StandardCharsets.UTF_8), payload));
    }

    private static String signV2(String key, String payload) {
        return HexFormat.of().formatHex(hmac(k2(key), payload));
    }

    private static String encode(String payload, String sig) {
        return Base64.getUrlEncoder().encodeToString((payload + ":" + sig).getBytes(StandardCharsets.UTF_8));
    }

    /** A v1 cookie: only ever minted for the owner, whom every service has always accepted. */
    public static String mint(String key, String user, long exp) {
        String payload = user + ":" + exp;
        return encode(payload, signV1(key, payload));
    }

    /** A v2 cookie: for every account other than the owner. */
    public static String mintUser(String key, String user, long exp) {
        String payload = user + ":" + exp;
        return encode(payload, signV2(key, payload));
    }

    /**
     * The identity in a cookie, or null when it is not valid: badly formed, spelled in any way but the
     * one {@link #mint} writes, expired, signed with
     * another key, a v1 signature on any name but the owner's, or a v2 signature on the owner's.
     */
    public static Identity validate(String key, String owner, String cookie, long now) {
        if (key == null || key.isEmpty() || owner == null || cookie == null || cookie.isEmpty()) return null;
        String raw;
        try {
            byte[] bytes = Base64.getUrlDecoder().decode(cookie);
            // Only the one spelling this app writes is a cookie. The decoder also reads the same bytes
            // without the trailing "=" or with the spare bits of the last character changed; such a
            // respelling kept its signature but not its place on the signed-out list.
            if (!Base64.getUrlEncoder().encodeToString(bytes).equals(cookie)) return null;
            raw = new String(bytes, StandardCharsets.UTF_8);
        } catch (IllegalArgumentException e) {
            return null;
        }
        int i2 = raw.lastIndexOf(':');
        if (i2 < 0) return null;
        int i1 = raw.lastIndexOf(':', i2 - 1);
        if (i1 < 0) return null;
        String payload = raw.substring(0, i2); // "<user>:<exp>"
        String user = raw.substring(0, i1);
        boolean isOwner = user.equals(owner);
        String want = isOwner ? signV1(key, payload) : signV2(key, payload);
        if (!constantTimeEquals(raw.substring(i2 + 1), want)) return null;
        long exp;
        try {
            exp = Long.parseLong(raw.substring(i1 + 1, i2));
        } catch (NumberFormatException e) {
            return null;
        }
        return exp > now ? new Identity(user, isOwner, exp) : null;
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
