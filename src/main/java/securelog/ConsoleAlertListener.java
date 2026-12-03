package securelog;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.HashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Flags an IP address that produces {@code threshold} or more failed logins inside a
 * sliding time window.
 *
 * Data structures: a HashMap from IP to a Deque of recent failure times. Old times are
 * removed from the front of the deque as the window slides, so each entry is added and
 * removed at most once. That makes the whole pass O(n) for n log entries.
 */
public final class BruteForceRule implements DetectionRule {

    private final int threshold;
    private final Duration window;

    public BruteForceRule(int threshold, Duration window) {
        if (threshold < 1) {
            throw new IllegalArgumentException("threshold must be at least 1");
        }
        this.threshold = threshold;
        this.window = window;
    }

    @Override
    public String name() {
        return "BRUTE_FORCE";
    }

    @Override
    public List<Alert> evaluate(List<LogEntry> sortedEntries) {
        Map<String, Deque<LocalDateTime>> recentFailures = new HashMap<>();
        Set<String> alreadyFlagged = new HashSet<>();
        List<Alert> alerts = new ArrayList<>();

        for (LogEntry e : sortedEntries) {
            if (e.type() != EventType.FAILED_LOGIN) {
                continue;
            }
            Deque<LocalDateTime> times = recentFailures.computeIfAbsent(e.ip(), k -> new ArrayDeque<>());
            times.addLast(e.time());

            // Slide the window: drop failures that are now too old.
            while (!times.isEmpty() && Duration.between(times.peekFirst(), e.time()).compareTo(window) > 0) {
                times.removeFirst();
            }

            if (times.size() >= threshold && alreadyFlagged.add(e.ip())) {
                alerts.add(new Alert(Severity.MEDIUM, name(), e.ip(), e.time(),
                        times.size() + " failed logins within " + window.toSeconds() + "s (threshold " + threshold + ")"));
            }
        }
        return alerts;
    }
}
