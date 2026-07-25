package eu.osmosis.auth;

import java.io.InputStream;
import java.nio.charset.StandardCharsets;
import java.util.Map;

import org.springframework.core.io.ClassPathResource;
import org.springframework.http.CacheControl;
import org.springframework.http.ResponseEntity;
import org.springframework.web.bind.annotation.GetMapping;
import org.springframework.web.bind.annotation.RestController;

/**
 * Reports the build version this service is actually running, uncached, at
 * {@code /version}. The login page bakes the same value in at build time and
 * compares: a mismatch means the browser is showing a stale cached build.
 */
@RestController
public class VersionController {

    private final String version;

    public VersionController() {
        this.version = readVersion();
    }

    private static String readVersion() {
        try (InputStream in = new ClassPathResource("osmosis-version").getInputStream()) {
            String v = new String(in.readAllBytes(), StandardCharsets.UTF_8).trim();
            return v.isEmpty() ? "dev" : v;
        } catch (Exception e) {
            return "dev";
        }
    }

    @GetMapping("/version")
    public ResponseEntity<Map<String, String>> version() {
        return ResponseEntity.ok()
                .cacheControl(CacheControl.noStore())
                .body(Map.of("version", version));
    }
}
