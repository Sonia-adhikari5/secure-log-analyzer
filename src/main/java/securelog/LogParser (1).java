package securelog;

import java.time.LocalDateTime;

/** A finding raised by a {@link DetectionRule}. */
public record Alert(Severity severity, String rule, String ip, LocalDateTime time, String message) {

    @Override
    public String toString() {
        return String.format("[%s] %s | %s | ip=%s | %s", severity, time, rule, ip, message);
    }
}
