package securelog;

import java.time.Duration;
import java.time.LocalDateTime;
import java.util.ArrayList;
import java.util.List;
import java.util.Map;

/**
 * Minimal dependency-free test runner so the project builds with nothing but a JDK.
 * Each test either passes silently or throws; the runner reports and sets the exit code.
 */
public final class TestRunner {

    private static int passed = 0;
    private static int failed = 0;

    public static void main(String[] args) {
        run("parser accepts a valid line", TestRunner::parserAcceptsValidLine);
        run("parser rejects malformed lines", TestRunner::parserRejectsMalformed);
        run("parseLines skips comments and counts bad lines", TestRunner::parseLinesCounts);
        run("brute force fires at threshold", TestRunner::bruteForceFires);
        run("brute force ignores slow attempts", TestRunner::bruteForceIgnoresSlow);
        run("brute force flags an IP only once", TestRunner::bruteForceOnce);
        run("success after failures is HIGH", TestRunner::successAfterFailures);
        run("success without failures is ignored", TestRunner::successAlone);
        run("analyzer notifies listeners", TestRunner::analyzerNotifies);
        run("top offenders are ordered and limited", TestRunner::topOffenders);

        System.out.println();
        System.out.println(passed + " passed, " + failed + " failed");
        if (failed > 0) {
            System.exit(1);
        }
    }

    // ---- tests -------------------------------------------------------------

    private static void parserAcceptsValidLine() {
        var e = LogParser.parseLine("2026-11-20T10:15:30 FAILED_LOGIN user=admin ip=10.0.0.5");
        check(e.isPresent(), "should parse");
        check(e.get().type() == EventType.FAILED_LOGIN, "type");
        check(e.get().user().equals("admin"), "user");
        check(e.get().ip().equals("10.0.0.5"), "ip");
    }

    private static void parserRejectsMalformed() {
        check(LogParser.parseLine("garbage").isEmpty(), "garbage");
        check(LogParser.parseLine("2026-13-40T99:99:99 FAILED_LOGIN user=a ip=1.1.1.1").isEmpty(), "bad date");
        check(LogParser.parseLine("2026-11-20T10:15:30 FAILED_LOGIN user=a ip=not-an-ip").isEmpty(), "bad ip");
    }

    private static void parseLinesCounts() {
        ParseResult r = LogParser.parseLines(List.of(
                "# comment", "",
                "2026-11-20T10:00:00 SUCCESS_LOGIN user=a ip=1.1.1.1",
                "oops"));
        check(r.entries().size() == 1, "one entry");
        check(r.skippedLines() == 1, "one skipped");
    }

    private static void bruteForceFires() {
        var rule = new BruteForceRule(3, Duration.ofSeconds(60));
        check(rule.evaluate(failures("9.9.9.9", 3, 10)).size() == 1, "3 failures in 20s should alert");
    }

    private static void bruteForceIgnoresSlow() {
        var rule = new BruteForceRule(3, Duration.ofSeconds(60));
        check(rule.evaluate(failures("9.9.9.9", 3, 120)).isEmpty(), "failures 120s apart should not alert");
    }

    private static void bruteForceOnce() {
        var rule = new BruteForceRule(3, Duration.ofSeconds(60));
        check(rule.evaluate(failures("9.9.9.9", 10, 1)).size() == 1, "one alert per IP");
    }

    private static void successAfterFailures() {
        List<LogEntry> entries = failures("8.8.8.8", 4, 5);
        entries.add(entry(40, EventType.SUCCESS_LOGIN, "root", "8.8.8.8"));
        var alerts = new SuccessAfterFailuresRule(3, Duration.ofSeconds(60)).evaluate(entries);
        check(alerts.size() == 1, "one alert");
        check(alerts.get(0).severity() == Severity.HIGH, "high severity");
    }

    private static void successAlone() {
        var entries = new ArrayList<LogEntry>();
        entries.add(entry(0, EventType.SUCCESS_LOGIN, "sonia", "7.7.7.7"));
        check(new SuccessAfterFailuresRule(3, Duration.ofSeconds(60)).evaluate(entries).isEmpty(), "no alert");
    }

    private static void analyzerNotifies() {
        List<Alert> seen = new ArrayList<>();
        new LogAnalyzer()
                .addRule(new BruteForceRule(3, Duration.ofSeconds(60)))
                .addListener(seen::add)
                .analyze(failures("9.9.9.9", 3, 5));
        check(seen.size() == 1, "listener should receive the alert");
    }

    private static void topOffenders() {
        List<LogEntry> entries = new ArrayList<>();
        entries.addAll(failures("1.1.1.1", 5, 1));
        entries.addAll(failures("2.2.2.2", 2, 1));
        entries.addAll(failures("3.3.3.3", 8, 1));
        entries.addAll(failures("4.4.4.4", 1, 1));
        var top = LogAnalyzer.topOffenders(entries, 2);
        check(top.size() == 2, "limited to 2");
        check(top.get(0).equals(Map.entry("3.3.3.3", 8)), "worst first");
        check(top.get(1).equals(Map.entry("1.1.1.1", 5)), "second");
    }

    // ---- helpers -----------------------------------------------------------

    private static final LocalDateTime BASE = LocalDateTime.of(2026, 11, 20, 10, 0, 0);

    private static LogEntry entry(int secondsOffset, EventType type, String user, String ip) {
        return new LogEntry(BASE.plusSeconds(secondsOffset), type, user, ip);
    }

    private static List<LogEntry> failures(String ip, int count, int gapSeconds) {
        List<LogEntry> list = new ArrayList<>();
        for (int i = 0; i < count; i++) {
            list.add(entry(i * gapSeconds, EventType.FAILED_LOGIN, "admin", ip));
        }
        return list;
    }

    private static void run(String name, Runnable test) {
        try {
            test.run();
            passed++;
            System.out.println("PASS  " + name);
        } catch (Throwable t) {
            failed++;
            System.out.println("FAIL  " + name + " -> " + t.getMessage());
        }
    }

    private static void check(boolean condition, String message) {
        if (!condition) {
            throw new AssertionError(message);
        }
    }
}
