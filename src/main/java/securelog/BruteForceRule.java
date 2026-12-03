package securelog;

import java.util.ArrayList;
import java.util.Comparator;
import java.util.HashMap;
import java.util.List;
import java.util.Map;
import java.util.PriorityQueue;

/**
 * Coordinates the analysis. It holds a list of rules (Strategy pattern) and a list of
 * listeners (Observer pattern). It knows nothing about how any individual rule works.
 */
public final class LogAnalyzer {

    private final List<DetectionRule> rules = new ArrayList<>();
    private final List<AlertListener> listeners = new ArrayList<>();

    public LogAnalyzer addRule(DetectionRule rule) {
        rules.add(rule);
        return this;
    }

    public LogAnalyzer addListener(AlertListener listener) {
        listeners.add(listener);
        return this;
    }

    /** Runs every rule, notifies listeners, and returns all alerts ordered by time. */
    public List<Alert> analyze(List<LogEntry> entries) {
        List<LogEntry> sorted = new ArrayList<>(entries);
        sorted.sort(Comparator.comparing(LogEntry::time));

        List<Alert> all = new ArrayList<>();
        for (DetectionRule rule : rules) {
            all.addAll(rule.evaluate(sorted));
        }
        all.sort(Comparator.comparing(Alert::time));

        for (Alert alert : all) {
            for (AlertListener listener : listeners) {
                listener.onAlert(alert);
            }
        }
        return all;
    }

    /** Counts failed logins per IP and returns the {@code n} worst offenders, worst first. */
    public static List<Map.Entry<String, Integer>> topOffenders(List<LogEntry> entries, int n) {
        Map<String, Integer> counts = new HashMap<>();
        for (LogEntry e : entries) {
            if (e.type() == EventType.FAILED_LOGIN) {
                counts.merge(e.ip(), 1, Integer::sum);
            }
        }

        // Min-heap of size n: the smallest of the current top n sits at the head and is
        // evicted when something bigger arrives. O(m log n) for m distinct IPs.
        PriorityQueue<Map.Entry<String, Integer>> heap =
                new PriorityQueue<>(Map.Entry.<String, Integer>comparingByValue());
        for (Map.Entry<String, Integer> entry : counts.entrySet()) {
            heap.offer(entry);
            if (heap.size() > n) {
                heap.poll();
            }
        }

        List<Map.Entry<String, Integer>> result = new ArrayList<>(heap);
        result.sort(Map.Entry.<String, Integer>comparingByValue().reversed()
                .thenComparing(Map.Entry.comparingByKey()));
        return result;
    }
}
