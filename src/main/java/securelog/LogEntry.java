package securelog;

import java.util.List;

/**
 * Strategy interface: every detection technique implements this one method, so new
 * rules can be added without touching {@link LogAnalyzer} (open/closed principle).
 *
 * Implementations receive entries already sorted by time.
 */
public interface DetectionRule {

    String name();

    List<Alert> evaluate(List<LogEntry> sortedEntries);
}
