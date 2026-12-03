package securelog;

import java.io.IOException;
import java.nio.file.Files;
import java.nio.file.Path;
import java.time.LocalDateTime;
import java.time.format.DateTimeParseException;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.regex.Matcher;
import java.util.regex.Pattern;

/**
 * Turns raw log lines into {@link LogEntry} objects.
 *
 * Expected line format:
 *   2026-11-20T10:15:30 FAILED_LOGIN user=admin ip=10.0.0.5
 *
 * Blank lines and lines starting with '#' are ignored. Anything else that does not
 * match is counted as skipped rather than crashing the program, because real logs
 * are messy and one bad line should not stop an investigation.
 */
public final class LogParser {

    private static final Pattern LINE = Pattern.compile(
            "^(\\S+)\\s+(FAILED_LOGIN|SUCCESS_LOGIN)\\s+user=(\\S+)\\s+ip=(\\d{1,3}(?:\\.\\d{1,3}){3})$");

    private LogParser() {
    }

    public static Optional<LogEntry> parseLine(String line) {
        Matcher m = LINE.matcher(line.trim());
        if (!m.matches()) {
            return Optional.empty();
        }
        try {
            LocalDateTime time = LocalDateTime.parse(m.group(1));
            return Optional.of(new LogEntry(time, EventType.valueOf(m.group(2)), m.group(3), m.group(4)));
        } catch (DateTimeParseException e) {
            return Optional.empty();
        }
    }

    public static ParseResult parseLines(List<String> lines) {
        List<LogEntry> entries = new ArrayList<>();
        int skipped = 0;
        for (String raw : lines) {
            String line = raw.trim();
            if (line.isEmpty() || line.startsWith("#")) {
                continue;
            }
            Optional<LogEntry> parsed = parseLine(line);
            if (parsed.isPresent()) {
                entries.add(parsed.get());
            } else {
                skipped++;
            }
        }
        return new ParseResult(entries, skipped);
    }

    public static ParseResult parseFile(Path path) throws IOException {
        return parseLines(Files.readAllLines(path));
    }
}
