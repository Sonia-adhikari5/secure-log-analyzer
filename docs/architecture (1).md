# Architecture

## Overview

The program is a short pipeline: read lines, parse them into typed objects, run every detection rule over the sorted entries, and tell every listener about each alert.

```mermaid
flowchart LR
    F[auth.log] --> P[LogParser]
    P -->|List of LogEntry| A[LogAnalyzer]
    A --> R1[BruteForceRule]
    A --> R2[SuccessAfterFailuresRule]
    R1 -->|Alerts| A
    R2 -->|Alerts| A
    A -->|notify| L[AlertListener]
    L --> C[ConsoleAlertListener]
    A --> T[topOffenders: PriorityQueue]
```

## Class relationships

```mermaid
classDiagram
    class DetectionRule {
        <<interface>>
        +name() String
        +evaluate(List~LogEntry~) List~Alert~
    }
    class BruteForceRule
    class SuccessAfterFailuresRule
    class AlertListener {
        <<interface>>
        +onAlert(Alert)
    }
    class ConsoleAlertListener
    class LogAnalyzer {
        +addRule(DetectionRule)
        +addListener(AlertListener)
        +analyze(List~LogEntry~) List~Alert~
        +topOffenders(List~LogEntry~, int)$
    }
    class LogParser {
        +parseLine(String) Optional~LogEntry~
        +parseFile(Path) ParseResult
    }
    DetectionRule <|.. BruteForceRule
    DetectionRule <|.. SuccessAfterFailuresRule
    AlertListener <|.. ConsoleAlertListener
    LogAnalyzer o-- DetectionRule
    LogAnalyzer o-- AlertListener
    LogParser ..> LogEntry
```

## Design decisions

**Strategy pattern for rules.** Each detection technique is a separate class behind the `DetectionRule` interface. `LogAnalyzer` only calls `evaluate`, so adding a rule means writing a new class and registering it in `Main`. Nothing existing has to change, which is the open/closed design principle.

**Observer pattern for output.** `LogAnalyzer` does not print anything. It notifies `AlertListener`s, so printing, saving to a file or sending a message are all just different listeners.

**Immutable data.** `LogEntry`, `Alert` and `ParseResult` are Java records. Once created they cannot change, which removes a whole class of bugs when several rules read the same list.

**Fail soft on bad input.** The parser returns `Optional` for each line and the caller counts skipped lines. A malformed line is reported in the summary but never crashes the run.

**Separation of concerns.** Parsing, detection, coordination and the command line each live in their own class and can be tested on their own. This is a small example of a layered design: input, domain logic, output.

## Data structures chosen

- `HashMap<String, Deque<LocalDateTime>>` per rule: constant-time lookup of an IP's recent failures, and a deque lets old timestamps be removed from the front as the window slides.
- `HashSet<String>` in `BruteForceRule` so each IP is flagged once.
- `PriorityQueue` (min-heap) in `topOffenders`: keeps only the n largest counts, so it never sorts the whole map.
