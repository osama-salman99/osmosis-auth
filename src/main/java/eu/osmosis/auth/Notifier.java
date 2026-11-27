package eu.osmosis.auth;

import java.net.URI;
import java.net.http.HttpClient;
import java.net.http.HttpRequest;
import java.net.http.HttpResponse;
import java.time.Duration;
import java.util.concurrent.ExecutorService;
import java.util.concurrent.Executors;
import org.slf4j.Logger;
import org.slf4j.LoggerFactory;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Tells the owner's phone that someone signed up, as a notification from Admin itself: straight to every phone
 * that turned Admin's notifications on. Until one has, or when none of them can be reached, it goes through
 * Health's push inbox instead, so a sign-up is never missed. It never says who: no name and no personal data,
 * only that someone is waiting and where to look. Fire and forget, on its own thread: a failure is logged and
 * changes nothing for the person signing up.
 */
@Component
public class Notifier {

    private static final Logger log = LoggerFactory.getLogger(Notifier.class);

    static final String TITLE = "New sign-up";
    static final String MESSAGE = "Someone is waiting for access";

    /** Where a tap on Admin's own notification opens. */
    static final String OPENS = "/";
    static final String TAG = "signup";

    private final String url;
    private final String adminUrl;
    private final WebPush push;
    private final ExecutorService sender = Executors.newSingleThreadExecutor(r -> {
        Thread t = new Thread(r, "signup-notifier");
        t.setDaemon(true);
        return t;
    });
    // vps-health's inbox is plain HTTP/1.1 on its own loopback port (8201); its main port (8200) is
    // behind the login and turns a cookie-less post away with a redirect.
    private final HttpClient http = HttpClient.newBuilder()
            .version(HttpClient.Version.HTTP_1_1)
            .connectTimeout(Duration.ofSeconds(3))
            .build();

    public Notifier(@Value("${osmosis.auth.notify-url:http://127.0.0.1:8201/notify}") String url, Site site,
                    WebPush push) {
        this.url = url == null ? "" : url.trim();
        this.adminUrl = site.adminUrl();
        this.push = push;
    }

    static String body(String adminUrl) {
        return "{\"title\":\"" + TITLE + "\",\"message\":\"" + MESSAGE + "\",\"url\":\"" + json(adminUrl) + "\"}";
    }

    public void newSignup() {
        sender.execute(() -> {
            if (push != null && push.send(TITLE, MESSAGE, OPENS, TAG)) return;
            toHealth();
        });
    }

    /** Health's inbox: for as long as no phone has turned Admin's own notifications on. */
    void toHealth() {
        if (url.isEmpty()) return;
        HttpRequest req;
        try {
            req = HttpRequest.newBuilder(URI.create(url))
                    .timeout(Duration.ofSeconds(5))
                    .header("Content-Type", "application/json")
                    .POST(HttpRequest.BodyPublishers.ofString(body(adminUrl)))
                    .build();
        } catch (IllegalArgumentException e) {
            log.warn("Sign-up push not sent: the notify address is not a URL");
            return;
        }
        http.sendAsync(req, HttpResponse.BodyHandlers.discarding()).whenComplete((res, err) -> {
            if (err != null) {
                log.warn("Sign-up push not sent ({})", err.getClass().getSimpleName());
            } else if (res.statusCode() / 100 != 2) {
                log.warn("Sign-up push refused with HTTP {}", res.statusCode());
            }
        });
    }

    private static String json(String s) {
        StringBuilder b = new StringBuilder();
        for (char c : s.toCharArray()) {
            if (c == '"' || c == '\\') b.append('\\').append(c);
            else if (c < 0x20) b.append(String.format("\\u%04x", (int) c));
            else b.append(c);
        }
        return b.toString();
    }
}
