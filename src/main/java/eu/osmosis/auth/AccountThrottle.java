package eu.osmosis.auth;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.Map;
import org.springframework.stereotype.Component;

/**
 * A cap on wrong passwords for each account, whatever address they come from. The per-IP
 * {@link LoginThrottle} cannot stop someone who rotates through many addresses; this can.
 *
 * <p>A plain account lockout would let anyone lock the real person out by guessing wrong on
 * purpose. Instead the cap only applies to devices that have never signed in to that account: a
 * device that has (it carries a {@link KnownDevice} mark) is never held by it and its typos are not
 * counted. During an attack only strangers are stopped. A new device has to wait until the window
 * has passed. Each account has its own count, so guessing at one never holds another, and names
 * with no account are counted like any other so the cap says nothing about which names exist.
 * Like the per-IP throttle it lives in memory and forgets on a restart.
 */
@Component
public class AccountThrottle {

    // About 720 guesses a day at most per account, instead of 10 per 5 minutes for every address
    // an attacker owns.
    static final int MAX_FAILURES = 30;
    static final Duration WINDOW = Duration.ofHours(1);
    // Bounds the memory a flood of made-up names can take; the owner's count is never evicted.
    static final int MAX_TRACKED_ACCOUNTS = 5000;
    static final String OWNER_KEY = "owner";

    private final Map<String, Deque<Long>> failures = new LinkedHashMap<>();

    /** The count an account is kept under: the owner's, or a typed name's (already lower-cased). */
    static String key(boolean owner, String name) {
        if (owner) return OWNER_KEY;
        String n = name == null ? "" : name;
        return "u:" + (n.length() > 64 ? n.substring(0, 64) : n);
    }

    /** Counts one try at this account, before its password is checked; false (and not counted) past the cap. */
    public synchronized boolean tryTake(String account) {
        if (isBlocked(account)) return false;
        recordFailure(account);
        return true;
    }

    /** Takes one counted try back: the password was never checked. */
    public synchronized void giveBack(String account) {
        Deque<Long> d = failures.get(account);
        if (d != null) d.pollLast();
    }

    /** True while new devices have used up this account's wrong-password budget for this window. */
    public synchronized boolean isBlocked(String account) {
        Deque<Long> d = failures.get(account);
        if (d == null) return false;
        prune(d);
        return d.size() >= MAX_FAILURES;
    }

    /**
     * How many wrong passwords new devices have tried at this account in the current window: what the
     * owner's Admin page shows. Reading it changes nothing about the cap.
     */
    public synchronized int recentFailures(String account) {
        Deque<Long> d = failures.get(account);
        if (d == null) return 0;
        prune(d);
        return d.size();
    }

    /** Count one wrong password at this account from a device that has never signed in to it. */
    public synchronized void recordFailure(String account) {
        Deque<Long> d = failures.remove(account); // re-inserted last: the map stays oldest-first
        if (d == null) d = new ArrayDeque<>();
        prune(d);
        d.addLast(System.currentTimeMillis());
        while (d.size() > MAX_FAILURES) d.removeFirst();
        failures.put(account, d);
        evict();
    }

    /** A correct password for this account: its owner is here, so its count starts over. */
    public synchronized void reset(String account) {
        failures.remove(account);
    }

    private void evict() {
        if (failures.size() <= MAX_TRACKED_ACCOUNTS) return;
        // A paused name goes last: otherwise a flood of made-up names would push it out and end its pause early.
        for (boolean pausedToo : new boolean[] {false, true}) {
            Iterator<Map.Entry<String, Deque<Long>>> it = failures.entrySet().iterator();
            while (failures.size() > MAX_TRACKED_ACCOUNTS && it.hasNext()) {
                Map.Entry<String, Deque<Long>> e = it.next();
                if (!e.getKey().equals(OWNER_KEY) && (pausedToo || e.getValue().size() < MAX_FAILURES)) it.remove();
            }
        }
    }

    private static void prune(Deque<Long> d) {
        long cutoff = System.currentTimeMillis() - WINDOW.toMillis();
        while (!d.isEmpty() && d.peekFirst() < cutoff) d.removeFirst();
    }
}
