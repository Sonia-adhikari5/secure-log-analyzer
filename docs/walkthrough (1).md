
## One-minute explanation

The program reads a log of login events and looks for two patterns an analyst would care about. The first is many failed logins from one IP address in a short time (likely password guessing). The second is a successful login right after such a burst (the guessing may have worked, so it is rated HIGH). It prints the alerts and a short summary, including the three IPs with the most failures.

## How the sliding window works

Take threshold 5 and window 60 seconds. For each failed login, the IP's timestamp is added to the back of that IP's deque. Then timestamps at the front that are more than 60 seconds older than the current event are removed. If the deque size reaches 5, an alert is raised. Every timestamp is added once and removed at most once, so the whole pass is O(n). The `HashSet` stops the same IP being flagged again and again.

Trace on `203.0.113.50` in the sample log: failures at 10:02:10, :14, :18, :22, :27. After the fifth failure the deque holds 5 timestamps, all within 60 seconds, so the alert fires at 10:02:27. The sixth and seventh failures keep the deque at 5 or more, but the IP is already in the flagged set, so there is no duplicate alert.

## Complexity

- Parsing: O(n) for n lines, one regex match per line.
- Sorting entries by time: O(n log n). This is the dominant cost.
- Each rule: O(n) after sorting.
- `topOffenders`: O(n) to count, then O(m log k) for m distinct IPs and k results, using a heap of size k.
- Space: O(n) for the entries, O(m) for the per-IP structures.


## Connection to the semester

- Google Cybersecurity Professional Certificate: logs, detection, incident analysis, thinking like an analyst.
- Data Structures and Algorithms: hash maps, deques, heaps, complexity analysis.
- Object-Oriented Design course: classes and responsibilities, separation of concerns, UML. (Strategy and Observer go beyond this course, so be ready to say where you learned them.)
- Java module: records, enums, interfaces, collections, file I/O, regular expressions.
- Learning How to Learn: the tests were written to check understanding as the project grew, which is a form of retrieval practice.

## Ideas to extend (shows you understand it)

1. Add `ManyUsernamesRule`: one IP trying more than N different usernames (credential stuffing).
2. Add a `JsonAlertListener` that writes alerts to a file.
3. Add a rule for logins outside working hours.
