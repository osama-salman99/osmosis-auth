package eu.osmosis.auth;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.beans.factory.annotation.Value;
import org.springframework.stereotype.Component;

/**
 * Keeps sign-ups to what one person could plausibly need: a few tries an hour from one address,
 * and a cap on sign-ups a day for everyone together. In memory, like the login throttles.
 */
@Component
public class SignupThrottle {

    static final Duration IP_WINDOW = Duration.ofHours(1);
    static final Duration DAY = Duration.ofDays(1);
    static final int MAX_TRACKED_IPS = 20000;

    private final int perIp;
    private final int perDay;
    private final Map<String, Deque<Long>> byIp = new LinkedHashMap<>();
    private final Deque<Long> answered = new ArrayDeque<>();

    public SignupThrottle(@Value("${osmosis.auth.signup.per-ip-per-hour:5}") int perIp,
                          @Value("${osmosis.auth.signup.per-day:30}") int perDay) {
        this.perIp = perIp;
        this.perDay = perDay;
    }

    /** Counts one sign-up attempt from {@code ip}; false (and not counted) once it has had its share. */
    public synchronized boolean tryAttempt(String ip) {
        long now = System.currentTimeMillis();
        Deque<Long> d = byIp.remove(ip);
        if (d == null) d = new ArrayDeque<>();
        prune(d, now, IP_WINDOW);
        boolean ok = d.size() < perIp;
        if (ok) d.addLast(now);
        if (!d.isEmpty()) byIp.put(ip, d);
        Iterator<String> it = byIp.keySet().iterator();
        while (byIp.size() > MAX_TRACKED_IPS && it.hasNext()) {
            it.next();
            it.remove();
        }
        return ok;
    }

    /** True while fewer than the day's cap of sign-ups have been taken. */
    public synchronized boolean dayAllows() {
        prune(answered, System.currentTimeMillis(), DAY);
        return answered.size() < perDay;
    }

    public synchronized void recordAnswered() {
        answered.addLast(System.currentTimeMillis());
    }

    private static void prune(Deque<Long> d, long now, Duration window) {
        long cutoff = now - window.toMillis();
        while (!d.isEmpty() && d.peekFirst() < cutoff) d.removeFirst();
    }
}
