package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertTrue;

import java.io.ByteArrayInputStream;
import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.nio.charset.StandardCharsets;
import org.junit.jupiter.api.Test;
import org.springframework.boot.test.context.SpringBootTest;
import org.springframework.boot.test.web.server.LocalServerPort;
import org.springframework.test.context.DynamicPropertyRegistry;
import org.springframework.test.context.DynamicPropertySource;
import org.springframework.test.context.bean.override.convention.TestBean;

/**
 * A stranger's oversized request is refused before it is read: a JSON body becomes objects before the owner check
 * runs, and enough of them used up the memory and ended the process. Over a real port, as the limit is about the body
 * on the wire.
 */
@SpringBootTest(webEnvironment = SpringBootTest.WebEnvironment.RANDOM_PORT)
class RequestSizeTest {

    @DynamicPropertySource
    static void login(DynamicPropertyRegistry r) {
        TestLogin.register(r);
    }

    @TestBean(methodName = "eu.osmosis.auth.TestLogin#cheapPasswords")
    Passwords passwords;

    @LocalServerPort
    int port;

    private final HttpClient http = HttpClient.newHttpClient();

    private int send(String method, String path, String type, HttpRequest.BodyPublisher body) throws Exception {
        return http.send(HttpRequest.newBuilder(URI.create("http://localhost:" + port + path))
                .header("X-Forwarded-Host", "admin.example.test").header("X-Forwarded-Proto", "https")
                .header("Content-Type", type).method(method, body).build(),
                HttpResponse.BodyHandlers.discarding()).statusCode();
    }

    /** A JSON body of about this many bytes, made of many small objects. */
    private static byte[] objects(int bytes) {
        return ("{\"a\":[" + "{},".repeat(bytes / 3) + "{}]}").getBytes(StandardCharsets.UTF_8);
    }

    @Test
    void anOversizedBodyIsRefusedUnread() throws Exception {
        for (String[] route : new String[][] {{"PUT", "/api/push/subscription"}, {"POST", "/api/users/x/roles"}}) {
            assertEquals(413, send(route[0], route[1], "application/json",
                    HttpRequest.BodyPublishers.ofByteArray(objects(200_000))), route[1]);
            // Sent in pieces, without a length up front.
            int status = send(route[0], route[1], "application/json",
                    HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(objects(200_000))));
            assertTrue(status == 400 || status == 413, route[1] + " in pieces: " + status);
        }
    }

    @Test
    void anOrdinaryBodyStillGetsItsAnswer() throws Exception {
        for (HttpRequest.BodyPublisher body : new HttpRequest.BodyPublisher[] {
                HttpRequest.BodyPublishers.ofByteArray(objects(2_000)),
                HttpRequest.BodyPublishers.ofInputStream(() -> new ByteArrayInputStream(objects(2_000)))}) {
            assertEquals(401, send("PUT", "/api/push/subscription", "application/json", body), "not signed in");
        }
    }
}
