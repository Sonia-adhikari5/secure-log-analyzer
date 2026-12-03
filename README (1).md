# Secure Log Analyzer

A small command-line tool, written in plain Java, that reads an authentication log and reports suspicious login behaviour such as brute-force attempts and successful logins that follow a burst of failures.

**Module:** IDE202 Software Engineering Internship, College of Science and Technology, Royal University of Bhutan
**Author:** Sonia Adhikari (02250371), 2SWE
**Purpose:** Capstone artefact that applies material from the semester: Java programming, data structures and algorithms, software design patterns, and cybersecurity fundamentals.

## Why this project

During the semester I completed the Google Cybersecurity Professional Certificate, Data Structures and Algorithms, the Object-Oriented Design course and Learning How to Learn, alongside the Java module. This tool is where those four areas meet in one working program:

- **Cybersecurity:** the detection rules are based on a real analyst task, spotting brute-force and credential-guessing patterns in authentication logs.
- **Data structures and algorithms:** a `HashMap` of `Deque`s implements a sliding time window in linear time, and a size-limited `PriorityQueue` (min-heap) finds the worst offenders.
- **Software design:** detection techniques are interchangeable `DetectionRule` strategies, and output goes through `AlertListener` observers, so new rules and new outputs can be added without changing the core.
- **Java:** records, enums, interfaces, collections, `java.time`, regular expressions, file I/O.

## Requirements

Java 17 or newer (JDK). No other dependencies.

## Build, test and run

```bash
bash build.sh
```

This compiles the source, runs the test suite, then analyses `sample-logs/auth.log`.

To run it on your own file:

```bash
javac -d out $(find src -name '*.java')
java -cp out securelog.Main path/to/your.log --threshold 5 --window 60
```

`--threshold` is the number of failures that triggers an alert (default 5). `--window` is the time window in seconds (default 60).

## Log format

One event per line:

```text
2026-11-20T10:15:30 FAILED_LOGIN user=admin ip=10.0.0.5
2026-11-20T10:15:41 SUCCESS_LOGIN user=admin ip=10.0.0.5
```

Blank lines and lines starting with `#` are ignored. Any other line that does not match is counted as skipped, so one bad line never stops the analysis.

## Example output

```text
Analysing sample-logs/auth.log (threshold=5, window=60s)
-----------------------------------------------------------
[MEDIUM] 2026-11-20T10:02:27 | BRUTE_FORCE | ip=203.0.113.50 | 5 failed logins within 60s (threshold 5)
[MEDIUM] 2026-11-20T10:31:03 | BRUTE_FORCE | ip=198.51.100.99 | 5 failed logins within 60s (threshold 5)
[HIGH] 2026-11-20T10:31:09 | SUCCESS_AFTER_FAILURES | ip=198.51.100.99 | user 'admin' logged in successfully after 5 recent failures from this IP
-----------------------------------------------------------
Entries parsed : 18
Lines skipped  : 1
Alerts raised  : 3
Top offenders (failed logins):
  203.0.113.50 -> 7
  198.51.100.99 -> 5
  198.51.100.7 -> 1
```

## Project structure

```text
secure-log-analyzer/
|-- src/main/java/securelog/
|   |-- Main.java                    command line entry point
|   |-- LogParser.java               regex-based line parsing, skips bad lines
|   |-- LogEntry.java / EventType.java / ParseResult.java
|   |-- DetectionRule.java           Strategy interface
|   |-- BruteForceRule.java          N failures from one IP inside a time window
|   |-- SuccessAfterFailuresRule.java  success right after a burst of failures
|   |-- Alert.java / Severity.java
|   |-- AlertListener.java           Observer interface
|   |-- ConsoleAlertListener.java
|   `-- LogAnalyzer.java             runs rules, notifies listeners, top-N offenders
|-- src/test/java/securelog/TestRunner.java   10 dependency-free tests
|-- sample-logs/auth.log             fictional demo data
|-- docs/architecture.md             design and diagrams
|-- docs/walkthrough.md              how it works, complexity, testing notes
|-- build.sh                         compile, test, run
`-- .github/workflows/ci.yml         GitHub Actions: build and test on every push
```

## Testing

`TestRunner` covers parsing (valid, malformed, comments), both detection rules (fires at threshold, ignores slow attempts, alerts once per IP, ignores a lone success), listener notification and top-N ordering. All 10 tests pass locally and the same script runs in GitHub Actions on each push.

## Limitations and future work

- Only two event types are understood; real logs (for example Linux `auth.log` or Windows event logs) would need extra parsers.
- Logs are read fully into memory, which is fine for small files but not for very large ones; a streaming version would be the next step.
- Possible new rules: login from an unusual hour, one IP trying many different usernames, impossible travel between locations.
- Alerts only print to the console; an `AlertListener` that writes JSON or sends an email would be a small addition.


