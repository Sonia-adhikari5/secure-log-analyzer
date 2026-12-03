package securelog;

import java.io.IOException;
import java.nio.file.Path;
import java.time.Duration;
import java.util.List;
import java.util.Map;

/**
 * Command line entry point.
 *
 * Usage: java -cp out securelog.Main <logfile> [--threshold N] [--window SECONDS]
 */
public final class Main {

    public static void main(String[] args) throws IOException {
        if (args.length < 1) {
            System.err.println("Usage: java securelog.Main <logfile> [--threshold N] [--window SECONDS]");
            System.exit(1);
        }

        Path file = Path.of(args[0]);
        int threshold = 5;
        int windowSeconds = 60;
        for (int i = 1; i < args.length - 1; i++) {
            if (args[i].equals("--threshold")) {
                threshold = Integer.parseInt(args[i + 1]);
            } else if (args[i].equals("--window")) {
                windowSeconds = Integer.parseInt(args[i + 1]);
            }
        }

        ParseResult parsed = LogParser.parseFile(file);
        Duration window = Duration.ofSeconds(windowSeconds);

        LogAnalyzer analyzer = new LogAnalyzer()
                .addRule(new BruteForceRule(threshold, window))
                .addRule(new SuccessAfterFailuresRule(threshold, window))
                .addListener(new ConsoleAlertListener());

        System.out.println("Analysing " + file + " (threshold=" + threshold + ", window=" + windowSeconds + "s)");
        System.out.println("-----------------------------------------------------------");
        List<Alert> alerts = analyzer.analyze(parsed.entries());

        System.out.println("-----------------------------------------------------------");
        System.out.println("Entries parsed : " + parsed.entries().size());
        System.out.println("Lines skipped  : " + parsed.skippedLines());
        System.out.println("Alerts raised  : " + alerts.size());
        System.out.println("Top offenders (failed logins):");
        for (Map.Entry<String, Integer> e : LogAnalyzer.topOffenders(parsed.entries(), 3)) {
            System.out.println("  " + e.getKey() + " -> " + e.getValue());
        }
    }
}
