package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;

/**
 * A browser on an address neither site has gets a page in this service's look with a way back,
 * never Spring's bare "Whitelabel Error Page". A real server, because the error page is drawn on
 * the server's own error pass, which a mocked request never takes.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class ErrorPageTest {

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @LocalServerPort
    int port;

    private final HttpClient http = HttpClient.newHttpClient();

    private HttpResponse<String> page(String host, String path) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("Accept", "text/html")
                .header("X-Forwarded-Host", host)
                .header("X-Forwarded-Proto", "https")
                .build(), HttpResponse.BodyHandlers.ofString());
    }

    @Test
    void aWrongAddressOnTheSignInSiteLeadsBackToSignIn() throws Exception {
        HttpResponse<String> r = page("auth.example.test", "/no-such-page");
        assertEquals(404, r.statusCode());
        assertFalse(r.body().contains("Whitelabel"), "Spring's bare error page");
        assertTrue(r.body().contains("This page doesn&#39;t exist"), r.body());
        assertTrue(r.body().contains("href=\"https://auth.example.test/\""), "a way back to sign in");
        assertTrue(r.body().contains("id=\"osmosis-ver\""), "the version badge");
        assertEquals("no-store", r.headers().firstValue("Cache-Control").orElse(""), "an error page is never kept");
    }

    @Test
    void aWrongAddressOnTheAdminSiteLeadsBackToAdmin() throws Exception {
        HttpResponse<String> r = page("admin.example.test", "/no-such-page");
        assertEquals(404, r.statusCode());
        assertTrue(r.body().contains("href=\"https://admin.example.test/\""), r.body());
        assertTrue(r.body().contains("Open Admin"));
    }

    @Test
    void theSignInAddressOpenedDirectlyShowsTheForm() throws Exception {
        HttpResponse<String> r = page("auth.example.test", "/login?next=https%3A%2F%2Fcart.example.test%2F");
        // Spring Boot 4.2 sends a redirect on the same site as "303, go to /..." (it was "302, go to
        // https://auth.example.test/..."); a browser follows both the same way.
        assertEquals(303, r.statusCode());
        assertEquals("no-store", r.headers().firstValue("Cache-Control").orElse(""));
        assertEquals("/?next=https%3A%2F%2Fcart.example.test%2F",
                r.headers().firstValue("Location").orElse(""));
    }

    @Test
    void aNonBrowserStillGetsThePlainAnswer() throws Exception {
        HttpResponse<String> r = http.send(HttpRequest.newBuilder(
                        URI.create("http://localhost:" + port + "/no-such-page"))
                .header("Accept", "application/json").build(), HttpResponse.BodyHandlers.ofString());
        assertEquals(404, r.statusCode());
        assertTrue(r.body().startsWith("{"), r.body());
    }
}
