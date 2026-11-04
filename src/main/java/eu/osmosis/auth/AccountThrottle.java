package eu.osmosis.auth;

import java.time.Duration;
import java.util.ArrayDeque;
import java.util.Deque;
import org.springframework.stereotype.Component;

/**
 * A cap on wrong passwords for the whole account, whatever address they come from. The per-IP
 * {@link LoginThrottle} cannot stop someone who rotates through many addresses; this can.
 *
 * <p>There is one account, so a plain account lockout would let anyone lock the real user out by
 * guessing wrong on purpose. Instead the cap only applies to devices that have never signed in:
 * a device that has (it carries a {@link KnownDevice} cookie) is never held by it and its typos are
 * not counted. During an attack only strangers are stopped. A new device has to wait until the
 * window has passed. Like the per-IP throttle it lives in memory and forgets on a restart.
 */
@Component
public class AccountThrottle {

    // About 720 guesses a day at most, instead of 10 per 5 minutes for every address an attacker owns.
    static final int MAX_FAILURES = 30;
    static final Duration WINDOW = Duration.ofHours(1);

    private final Deque<Long> failures = new ArrayDeque<>();

    /** True while new devices have used up the account's wrong-password budget for this window. */
    public synchronized boolean isBlocked() {
        prune();
        return failures.size() >= MAX_FAILURES;
    }

    /** Count one wrong password from a device that has never signed in. */
    public synchronized void recordFailure() {
        prune();
        failures.addLast(System.currentTimeMillis());
        while (failures.size() > MAX_FAILURES) failures.removeFirst();
    }

    /** A correct password from any device: the real user is here, so the count starts over. */
    public synchronized void reset() {
        failures.clear();
    }

    private void prune() {
        long cutoff = System.currentTimeMillis() - WINDOW.toMillis();
        while (!failures.isEmpty() && failures.peekFirst() < cutoff) failures.removeFirst();
    }
}
