package eu.osmosis.auth;

import jakarta.servlet.http.HttpServletRequest;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * The real visitor, for the throttles. Only a header that the proxy in front always overwrites can
 * be believed: one it merely passes along says whatever the visitor typed, and a brute-force would
 * hand the throttle a fresh "IP" on every attempt. So which header to trust is configuration —
 * CF-Connecting-IP here, where DNS is Cloudflare-proxied and Cloudflare overwrites it — and without
 * one we fall back to the first X-Forwarded-For hop (which Caddy resets itself), then the direct peer.
 */
@Component
public class ClientIp {

    private final String header;

    public ClientIp(@Value("${osmosis.auth.client-ip-header:}") String header) {
        this.header = header == null ? "" : header.trim();
    }

    public String of(HttpServletRequest req) {
        if (!header.isEmpty()) {
            String v = req.getHeader(header);
            if (v != null && !v.isBlank()) return v.trim();
        }
        String xff = req.getHeader("X-Forwarded-For");
        if (xff != null && !xff.isBlank()) {
            int comma = xff.indexOf(',');
            return (comma > 0 ? xff.substring(0, comma) : xff).trim();
        }
        return req.getRemoteAddr();
    }
}
