package eu.osmosis.auth;

import static org.junit.jupiter.api.Assertions.assertEquals;
import static org.junit.jupiter.api.Assertions.assertFalse;
import static org.junit.jupiter.api.Assertions.assertNotNull;
import static org.junit.jupiter.api.Assertions.assertTrue;

import com.sun.net.httpserver.HttpServer;
import java.net.InetAddress;
import java.net.InetSocketAddress;
import java.nio.charset.StandardCharsets;
import java.util.List;
import java.util.Map;
import java.util.concurrent.CompletableFuture;
import java.util.concurrent.TimeUnit;
import org.junit.jupiter.api.Test;
import org.springframework.beans.factory.annotation.Value;

/**
 * A sign-up is a notification from Admin itself once a phone has turned Admin's notifications on; until then (or
 * when no phone can be reached) it goes to vps-health's inbox, which listens on its own loopback port (8201) and
 * refuses anything a proxy or a browser would have touched. Its main port (8200) is behind the login
 * and answers a cookie-less post with a redirect, so a push sent there is silently lost.
 */
class NotifierTest {

    // vps-health push/http.go fromThisHost: any of these makes the inbox refuse the request.
    static final List<String> REFUSED_BY_HEALTH = List.of("Forwarded", "X-Forwarded-For",
            "X-Forwarded-Host", "X-Forwarded-Proto", "X-Real-Ip", "Via", "Origin", "Sec-Fetch-Site");

    @Test
    void defaultAddressIsHealthsInboxNotItsWalledMainPort() throws Exception {
        Value v = Notifier.class.getConstructor(String.class, Site.class, WebPush.class)
                .getParameters()[0].getAnnotation(Value.class);
        assertNotNull(v);
        assertEquals("${osmosis.auth.notify-url:http://127.0.0.1:8201/notify}", v.value());
    }

    @Test
    void postsOnlyWhatHealthsInboxAccepts() throws Exception {
        CompletableFuture<Map<String, Object>> seen = new CompletableFuture<>();
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/notify", ex -> {
            byte[] body = ex.getRequestBody().readAllBytes();
            seen.complete(Map.of(
                    "method", ex.getRequestMethod(),
                    "headers", ex.getRequestHeaders(),
                    "loopback", ex.getRemoteAddress().getAddress().isLoopbackAddress(),
                    "body", new String(body, StandardCharsets.UTF_8)));
            ex.sendResponseHeaders(202, -1);
            ex.close();
        });
        server.start();
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/notify";
            new Notifier(url, new Site("example.test", "", "", ""), noPhones()).newSignup();
            Map<String, Object> req = seen.get(10, TimeUnit.SECONDS);

            assertEquals("POST", req.get("method"));
            assertTrue((Boolean) req.get("loopback"));
            @SuppressWarnings("unchecked")
            Map<String, List<String>> headers = (Map<String, List<String>>) req.get("headers");
            for (String h : REFUSED_BY_HEALTH) {
                assertFalse(headers.keySet().stream().anyMatch(k -> k.equalsIgnoreCase(h)),
                        "sends " + h + ", which vps-health's inbox refuses");
            }
            assertFalse(headers.keySet().stream().anyMatch(k -> k.equalsIgnoreCase("Upgrade")),
                    "asks to switch to HTTP/2; the inbox speaks plain HTTP/1.1");
            String body = (String) req.get("body");
            assertTrue(body.contains("\"title\":\"New sign-up\""), body);
            assertTrue(body.contains("\"url\":\"https://admin.example.test/\""), body);
        } finally {
            server.stop(0);
        }
    }

    /** Admin with no phone signed up: nothing to send to. */
    static WebPush noPhones() {
        return new WebPush(null, null) {
            @Override
            public boolean send(String title, String body, String url, String tag) {
                return false;
            }
        };
    }

    /** Health's inbox, counting what it is sent. */
    static HttpServer inbox(java.util.concurrent.BlockingQueue<String> got) throws Exception {
        HttpServer server = HttpServer.create(new InetSocketAddress(InetAddress.getLoopbackAddress(), 0), 0);
        server.createContext("/notify", ex -> {
            got.add(new String(ex.getRequestBody().readAllBytes(), StandardCharsets.UTF_8));
            ex.sendResponseHeaders(202, -1);
            ex.close();
        });
        server.start();
        return server;
    }

    @Test
    void withAPhoneSignedUpTheAlertComesFromAdminNotHealth() throws Exception {
        java.util.concurrent.BlockingQueue<String> health = new java.util.concurrent.LinkedBlockingQueue<>();
        java.util.concurrent.BlockingQueue<String> admin = new java.util.concurrent.LinkedBlockingQueue<>();
        HttpServer server = inbox(health);
        try {
            WebPush phone = new WebPush(null, null) {
                @Override
                public boolean send(String title, String body, String url, String tag) {
                    admin.add(title + "|" + body + "|" + url + "|" + tag);
                    return true;
                }
            };
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/notify";
            new Notifier(url, new Site("example.test", "", "", ""), phone).newSignup();
            assertEquals("New sign-up|Someone is waiting for access|/|signup", admin.poll(10, TimeUnit.SECONDS));
            assertEquals(null, health.poll(1, TimeUnit.SECONDS), "Health was told too");
        } finally {
            server.stop(0);
        }
    }

    @Test
    void withNoPhoneSignedUpHealthStillTellsTheOwner() throws Exception {
        java.util.concurrent.BlockingQueue<String> health = new java.util.concurrent.LinkedBlockingQueue<>();
        HttpServer server = inbox(health);
        try {
            String url = "http://127.0.0.1:" + server.getAddress().getPort() + "/notify";
            new Notifier(url, new Site("example.test", "", "", ""), noPhones()).newSignup();
            String body = health.poll(10, TimeUnit.SECONDS);
            assertNotNull(body, "the sign-up was lost");
            assertTrue(body.contains("\"title\":\"New sign-up\""), body);
        } finally {
            server.stop(0);
        }
    }
}
