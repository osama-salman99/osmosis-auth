package eu.osmosis.auth;

import java.math.BigInteger;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.ByteBuffer;
import java.nio.charset.StandardCharsets;
import java.security.AlgorithmParameters;
import java.security.GeneralSecurityException;
import java.security.KeyFactory;
import java.security.KeyPair;
import java.security.KeyPairGenerator;
import java.security.PrivateKey;
import java.security.SecureRandom;
import java.security.Signature;
import java.security.interfaces.ECPublicKey;
import java.security.spec.ECGenParameterSpec;
import java.security.spec.ECParameterSpec;
import java.security.spec.ECPoint;
import java.security.spec.ECPublicKeySpec;
import java.security.spec.PKCS8EncodedKeySpec;
import java.time.Duration;
import java.time.Instant;
import java.util.Arrays;
import java.util.Base64;
import java.util.List;
import java.util.Set;
import javax.crypto.Cipher;
import javax.crypto.KeyAgreement;
import javax.crypto.Mac;
import javax.crypto.spec.GCMParameterSpec;
import javax.crypto.spec.SecretKeySpec;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.stereotype.Component;

/**
 * Admin's own notifications, straight to the owner's home-screen app through the phone's push service (Apple's,
 * for an iPhone). The standard Web Push protocol with only the JDK, as the fleet's other apps do it: each message
 * is encrypted for the phone (RFC 8291), so the push service carries it without being able to read it, and signed
 * with Admin's key (VAPID, RFC 8292), which the phone checks against the key it signed up with.
 */
@Component
public class WebPush {

    private static final Logger log = LoggerFactory.getLogger(WebPush.class);

    /** Only the push services of real phones and browsers: the server posts to whatever address is stored. */
    static final Set<String> PUSH_HOSTS = Set.of(".push.apple.com", ".googleapis.com", ".mozilla.com", ".notify.windows.com");

    private static final Base64.Encoder B64 = Base64.getUrlEncoder().withoutPadding();
    private static final Base64.Decoder UNB64 = Base64.getUrlDecoder();

    private final PushStore store;
    private final String contact;
    private final HttpClient http = HttpClient.newBuilder().connectTimeout(Duration.ofSeconds(5)).build();
    private final SecureRandom random = new SecureRandom();

    public WebPush(PushStore store, Site site) {
        this.store = store;
        // Who the push services may contact about this sender.
        this.contact = site == null ? "https://admin.example.test" : site.adminOrigin();
    }

    /** The public half of the signing key, as the page hands it to the phone when it signs up. Made on first use. */
    public synchronized String publicKey() {
        return key().publicKey();
    }

    private PushStore.Key key() {
        return store.key().orElseGet(() -> {
            try {
                KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
                g.initialize(new ECGenParameterSpec("secp256r1"));
                KeyPair pair = g.generateKeyPair();
                return store.keepKey(new PushStore.Key(B64.encodeToString(pair.getPrivate().getEncoded()),
                        B64.encodeToString(raw((ECPublicKey) pair.getPublic()))));
            } catch (GeneralSecurityException e) {
                throw new IllegalStateException(e);
            }
        });
    }

    /** False when the address is not a push service's, so nothing is stored that the server would post to blindly. */
    public static boolean isPushService(String endpoint) {
        try {
            URI u = URI.create(endpoint);
            String host = u.getHost();
            return "https".equals(u.getScheme()) && host != null && PUSH_HOSTS.stream().anyMatch(host::endsWith);
        } catch (IllegalArgumentException e) {
            return false;
        }
    }

    /**
     * Sends to every phone that signed up. True when at least one push service took it, false when none did or no
     * phone has signed up. Never throws. A phone its push service no longer knows is forgotten.
     */
    public boolean send(String title, String body, String url, String tag) {
        List<PushStore.Phone> all;
        try {
            all = store.phones();
        } catch (UserStore.Unavailable e) {
            return false;
        }
        boolean any = false;
        for (PushStore.Phone p : all) {
            any |= sendTo(p, title, body, url, tag);
        }
        return any;
    }

    /** Sends to one phone. Never throws. */
    public boolean sendTo(PushStore.Phone p, String title, String body, String url, String tag) {
        try {
            URI endpoint = URI.create(p.endpoint());
            HttpRequest req = HttpRequest.newBuilder(endpoint)
                    .timeout(Duration.ofSeconds(10))
                    .header("Authorization", vapid(endpoint))
                    .header("Content-Encoding", "aes128gcm")
                    .header("Content-Type", "application/octet-stream")
                    // A day: a phone that is off overnight still gets it in the morning.
                    .header("TTL", "86400")
                    .header("Urgency", "normal")
                    .POST(HttpRequest.BodyPublishers.ofByteArray(encrypt(payload(title, body, url, tag),
                            UNB64.decode(p.p256dh()), UNB64.decode(p.auth()))))
                    .build();
            int status = http.send(req, HttpResponse.BodyHandlers.discarding()).statusCode();
            if (status == 404 || status == 410) {
                log.info("push service no longer knows a phone ({}); forgetting it", status);
                store.forget(p);
                return false;
            }
            if (status / 100 != 2) {
                log.warn("push service answered {} for {}", status, endpoint.getHost());
                return false;
            }
            return true;
        } catch (Exception e) {
            log.warn("push send failed ({})", e.getClass().getSimpleName());
            return false;
        }
    }

    /** What the page's service worker reads to draw the notification. */
    static byte[] payload(String title, String body, String url, String tag) {
        return ("{\"title\":\"" + json(title) + "\",\"body\":\"" + json(body) + "\",\"url\":\"" + json(url)
                + "\",\"tag\":\"" + json(tag) + "\"}").getBytes(StandardCharsets.UTF_8);
    }

    static String json(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.toString();
    }

    /** The Authorization header: a short-lived token for this push service, signed with Admin's key. */
    String vapid(URI endpoint) throws GeneralSecurityException {
        String audience = endpoint.getScheme() + "://" + endpoint.getHost();
        long exp = Instant.now().plus(Duration.ofHours(12)).getEpochSecond();
        String header = B64.encodeToString("{\"typ\":\"JWT\",\"alg\":\"ES256\"}".getBytes(StandardCharsets.UTF_8));
        String claims = B64.encodeToString(("{\"aud\":\"" + audience + "\",\"exp\":" + exp + ",\"sub\":\"" + contact + "\"}")
                .getBytes(StandardCharsets.UTF_8));
        PushStore.Key key = key();
        PrivateKey signer = KeyFactory.getInstance("EC").generatePrivate(new PKCS8EncodedKeySpec(UNB64.decode(key.privateKey())));
        // P1363 is the plain 64-byte r||s a JWT wants, not the DER the JDK gives by default.
        Signature sig = Signature.getInstance("SHA256withECDSAinP1363Format");
        sig.initSign(signer);
        sig.update((header + "." + claims).getBytes(StandardCharsets.US_ASCII));
        return "vapid t=" + header + "." + claims + "." + B64.encodeToString(sig.sign()) + ", k=" + key.publicKey();
    }

    /**
     * RFC 8291: one aes128gcm record readable only by the phone holding the private half of {@code uaPublic}
     * and the {@code authSecret}. A fresh key pair and salt for every message.
     */
    byte[] encrypt(byte[] plaintext, byte[] uaPublic, byte[] authSecret) throws GeneralSecurityException {
        KeyPairGenerator g = KeyPairGenerator.getInstance("EC");
        g.initialize(new ECGenParameterSpec("secp256r1"));
        KeyPair as = g.generateKeyPair();
        byte[] salt = new byte[16];
        random.nextBytes(salt);
        return encrypt(plaintext, uaPublic, authSecret, as, salt);
    }

    static byte[] encrypt(byte[] plaintext, byte[] uaPublic, byte[] authSecret, KeyPair as, byte[] salt) throws GeneralSecurityException {
        byte[] asPublic = raw((ECPublicKey) as.getPublic());
        KeyAgreement ka = KeyAgreement.getInstance("ECDH");
        ka.init(as.getPrivate());
        ka.doPhase(publicKey(uaPublic), true);
        byte[] ecdh = ka.generateSecret();

        byte[] keyInfo = concat("WebPush: info\0".getBytes(StandardCharsets.US_ASCII), uaPublic, asPublic);
        byte[] ikm = hkdf(authSecret, ecdh, keyInfo, 32);
        byte[] cek = hkdf(salt, ikm, "Content-Encoding: aes128gcm\0".getBytes(StandardCharsets.US_ASCII), 16);
        byte[] nonce = hkdf(salt, ikm, "Content-Encoding: nonce\0".getBytes(StandardCharsets.US_ASCII), 12);

        Cipher c = Cipher.getInstance("AES/GCM/NoPadding");
        c.init(Cipher.ENCRYPT_MODE, new SecretKeySpec(cek, "AES"), new GCMParameterSpec(128, nonce));
        // 0x02 marks the last (and only) record.
        byte[] sealed = c.doFinal(concat(plaintext, new byte[] {2}));

        return ByteBuffer.allocate(16 + 4 + 1 + asPublic.length + sealed.length)
                .put(salt).putInt(4096).put((byte) asPublic.length).put(asPublic).put(sealed).array();
    }

    /** HKDF-SHA256 for outputs of one block, which is all this needs. */
    static byte[] hkdf(byte[] salt, byte[] ikm, byte[] info, int length) throws GeneralSecurityException {
        Mac mac = Mac.getInstance("HmacSHA256");
        mac.init(new SecretKeySpec(salt, "HmacSHA256"));
        byte[] prk = mac.doFinal(ikm);
        mac.init(new SecretKeySpec(prk, "HmacSHA256"));
        mac.update(info);
        mac.update((byte) 1);
        return Arrays.copyOf(mac.doFinal(), length);
    }

    /** A P-256 public key as the 65 bytes the web uses: 0x04, then x and y. */
    static byte[] raw(ECPublicKey key) {
        ECPoint w = key.getW();
        return concat(new byte[] {4}, fixed(w.getAffineX()), fixed(w.getAffineY()));
    }

    static ECPublicKey publicKey(byte[] raw) throws GeneralSecurityException {
        if (raw.length != 65 || raw[0] != 4) {
            throw new GeneralSecurityException("not an uncompressed P-256 key");
        }
        AlgorithmParameters p = AlgorithmParameters.getInstance("EC");
        p.init(new ECGenParameterSpec("secp256r1"));
        ECParameterSpec spec = p.getParameterSpec(ECParameterSpec.class);
        ECPoint point = new ECPoint(new BigInteger(1, Arrays.copyOfRange(raw, 1, 33)),
                new BigInteger(1, Arrays.copyOfRange(raw, 33, 65)));
        return (ECPublicKey) KeyFactory.getInstance("EC").generatePublic(new ECPublicKeySpec(point, spec));
    }

    private static byte[] fixed(BigInteger n) {
        byte[] b = n.toByteArray();
        byte[] out = new byte[32];
        int len = Math.min(b.length, 32);
        System.arraycopy(b, b.length - len, out, 32 - len, len);
        return out;
    }

    private static byte[] concat(byte[]... parts) {
        int n = 0;
        for (byte[] p : parts) n += p.length;
        ByteBuffer b = ByteBuffer.allocate(n);
        for (byte[] p : parts) b.put(p);
        return b.array();
    }
}
