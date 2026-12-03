package securelog;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayDeque;
import java.util.ArrayList;
import java.util.Deque;
import java.util.HashMap;
import java.util.List;
import java.util.Map;

/**
 * Flags a successful login that follows {@code threshold} or more failures from the
 * same IP within the window. This is the more serious pattern: it suggests the
 * password guessing may have worked, so the alert is HIGH severity.
 */
public final class SuccessAfterFailuresRule implements DetectionRule {

    private final int threshold;
    private final Duration window;

    public SuccessAfterFailuresRule(int threshold, Duration window) {
        if (threshold < 1) {
            throw new IllegalArgumentException("threshold must be at least 1");
        }
        this.threshold = threshold;
        this.window = window;
    }

    @Override
    public String name() {
        return "SUCCESS_AFTER_FAILURES";
    }

    @Override
    public List<Alert> evaluate(List<LogEntry> sortedEntries) {
        Map<String, Deque<LocalDateTime>> recentFailures = new HashMap<>();
        List<Alert> alerts = new ArrayList<>();

        for (LogEntry e : sortedEntries) {
            Deque<LocalDateTime> times = recentFailures.computeIfAbsent(e.ip(), k -> new ArrayDeque<>());
            while (!times.isEmpty() && Duration.between(times.peekFirst(), e.time()).compareTo(window) > 0) {
                times.removeFirst();
            }

            if (e.type() == EventType.FAILED_LOGIN) {
                times.addLast(e.time());
            } else if (times.size() >= threshold) {
                alerts.add(new Alert(Severity.HIGH, name(), e.ip(), e.time(),
                        "user '" + e.user() + "' logged in successfully after " + times.size()
                                + " recent failures from this IP"));
                times.clear(); // report this sequence once
            }
        }
        return alerts;
    }
}
