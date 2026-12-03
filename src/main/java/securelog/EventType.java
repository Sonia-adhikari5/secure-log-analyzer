package securelog;

import java.time.LocalDateTime;

/** One parsed line of an authentication log. Immutable. */
public record LogEntry(LocalDateTime time, EventType type, String user, String ip) {
}
