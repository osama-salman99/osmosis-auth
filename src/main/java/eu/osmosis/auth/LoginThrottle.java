package eu.osmosis.auth;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Map;
import java.util.concurrent.ConcurrentHashMap;
import org.springframework.stereotype.Component;

/**
 * In-memory per-IP sliding-window throttle for POST /login. An "IP" here is what {@link ClientIp#counted}
 * says: one IPv4 address, or a visitor's whole IPv6 network.
 *
 * <p>This is the fleet's single public login, so cap brute-force per source IP. Deliberately:
 * <ul>
 *   <li>keyed on IP — a cap on the account itself would let an attacker lock out the one real
 *       user, so the account-wide one ({@link AccountThrottle}) only ever holds new devices;</li>
 *   <li>generous, and it decays on its own within {@link #WINDOW} — there is <b>no permanent
 *       lockout</b>;</li>
 *   <li>reset the moment a valid login succeeds from that IP.</li>
 * </ul>
 *
 * <p>A try is counted before the password is checked ({@link #tryTake}) and forgiven after a correct one, so
 * a burst of tries sent at the same moment cannot all slip in under the cap while the first are still
 * being checked.
 */
@Component
public class LoginThrottle {

    // Only kicks in after many rapid failures, and forgives them within minutes — a fat-fingered
    // real user will never hit it, a scripted brute-force will.
    static final int MAX_FAILURES = 10;
    static final Duration WINDOW = Duration.ofMinutes(5);
    // Cap tracked IPs so a spray of spoofed source IPs can't grow the map without bound
    // (enforced by sweep() + evictDownToCap() in recordFailure). Package-private for the test.
    static final int MAX_TRACKED_IPS = 20_000;

    private final Map<String, Deque<Long>> failuresByIp = new ConcurrentHashMap<>();

    /** Number of IPs currently tracked — for the bound test only. */
    int trackedIps() {
        return failuresByIp.size();
    }

    /** Counts one try from this IP; false (and not counted) once it has used up the cap. */
    public synchronized boolean tryTake(String ip) {
        if (isBlocked(ip)) return false;
        recordFailure(ip);
        return true;
    }

    /** Takes one counted try back: the password was never checked (too busy, the database down). */
    public synchronized void giveBack(String ip) {
        Deque<Long> hits = failuresByIp.get(ip);
        if (hits == null) return;
        synchronized (hits) {
            hits.pollLast();
        }
    }

    /** True if this IP has hit the failure cap inside the current (decaying) window. */
    public boolean isBlocked(String ip) {
        Deque<Long> hits = failuresByIp.get(ip);
        if (hits == null) return false;
        synchronized (hits) {
            prune(hits);
            return hits.size() >= MAX_FAILURES;
        }
    }

    /** Record one failed attempt from this IP. */
    public void recordFailure(String ip) {
        if (failuresByIp.size() >= MAX_TRACKED_IPS) {
            sweep();            // first reclaim IPs whose failures have all decayed out of the window
            evictDownToCap();   // then, if a *live* flood still exceeds the cap, make it a real bound
        }
        Deque<Long> hits = failuresByIp.computeIfAbsent(ip, k -> new ArrayDeque<>());
        synchronized (hits) {
            prune(hits);
            hits.addLast(System.currentTimeMillis());
        }
    }

    /** Clear this IP's history — called on a successful login so a good user always starts fresh. */
    public void reset(String ip) {
        failuresByIp.remove(ip);
    }

    private static void prune(Deque<Long> hits) {
        long cutoff = System.currentTimeMillis() - WINDOW.toMillis();
        while (!hits.isEmpty() && hits.peekFirst() < cutoff) {
            hits.pollFirst();
        }
    }

    private void sweep() {
        failuresByIp.values().removeIf(hits -> {
            synchronized (hits) {
                prune(hits);
                return hits.isEmpty();
            }
        });
    }

    // sweep() only reclaims IPs whose failures have all *decayed*; a burst of more than
    // MAX_TRACKED_IPS still-live IPs (a spoofed/botnet spray) reclaims nothing, so without
    // this the map grew past the "cap" the field comment promises and every further failure
    // paid an O(n) sweep. Evict arbitrary entries until back under the cap so it is a genuine
    // bound. Dropping an IP only resets its (per-IP, 5-min, no-lockout) budget, so the cost is
    // a marginally weaker throttle for those IPs under an attack that already needs tens of
    // thousands of distinct source addresses (and CF-Connecting-IP is not spoofable).
    //
    // It evicts down to 90% of the cap, not just below it: stopping one short of the cap meant the
    // very next new IP was at the cap again, so under a flood *every* failure still paid the O(n)
    // sweep. The headroom makes that one sweep per ~2,000 new IPs.
    private void evictDownToCap() {
        var it = failuresByIp.keySet().iterator();
        while (failuresByIp.size() >= MAX_TRACKED_IPS * 9 / 10 && it.hasNext()) {
            it.next();
            it.remove();
        }
    }
}
