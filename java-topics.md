# ThreatGate Backend — Core Java Syllabus Topics (Detailed Guide, Project Mapping & Examples)

This guide explains **every Core Java syllabus topic and sub-topic** in clear, simple language, shows **where each concept lives inside ThreatGate's consolidated 16-file backend (`backend/src/com/threatgate/`)**, and provides both **general syntax** and **real code examples from ThreatGate** for viva and walkthrough preparation.

---

## Architecture Quick-Map: All 16 Backend `.java` Files

| Package | File | Core Classes / Interfaces Inside | Primary Syllabus Concepts Demonstrated |
| :--- | :--- | :--- | :--- |
| `app` | `Main.java` | `Main` | OOP CLI menu, Scanner input validation, `switch` expressions, multi-catch exception handling, Streams (`toList()`) |
| `exception` | `ThreatGateException.java` | `ThreatGateException` + 6 checked subclasses (`AuthenticationException`, `DatabaseException`, `EntityNotFoundException`, `InvalidDataException`, `IpBlockedException`, `UnauthorizedRoleException`) | Inheritance (`extends`), constructors (`super`), checked exceptions, `throw` / `throws`, `@Serial` `serialVersionUID` |
| `model` | `GenericStore.java` | `GenericStore<T extends Models.Identifiable<ID>, ID>` | Generics, bounded wildcards (`? super T`, `? extends T`), `LinkedHashMap`, `synchronized`, Streams |
| `model` | `Models.java` | `Identifiable<ID>`, `DataRepository<T, ID>`, `Organization`, `User`, `DetectionRule`, `AttackLog`, `BlockedIp`, `InspectionRequest`, `RuleMatch`, `InspectionResult`, `CategoryCount`, `TimelineBucket`, `DashboardStats`, `CsvCodec` | Encapsulation, constructors, method overloading, `Comparable<T>`, `equals`/`hashCode`, `StringBuilder`, `StringJoiner`, `Serializable` |
| `db` | `DatabaseManager.java` | `RowMapper<T>`, `StatementBinder`, `DatabaseConfig`, `DatabaseConnection`, `JdbcTemplateHelper` | JDBC `Class.forName`, `DriverManager`, `Connection`, `Properties` File I/O, `@FunctionalInterface`, generics |
| `db` | `SchemaInitializer.java` | `SchemaInitializer` | DDL via `Statement.executeUpdate`, `SHOW TABLES`, `DatabaseMetaData`, dynamic schema inspection & `LinkedHashSet` |
| `db` | `ThreatGateDao.java` | `OrgDao`, `UserDao`, `RuleDao`, `AttackLogDao`, `BlockedIpDao` | `PreparedStatement`, parameterized binding, `RETURN_GENERATED_KEYS`, `ResultSet` mapping, CRUD |
| `service` | `AuthService.java` | `AuthService`, `PasswordUtil` | Encapsulation, `synchronized`, `Optional`, `MessageDigest` (`SHA-256`), `SecureRandom`, `Base64` |
| `service` | `RuleService.java` | `RuleService` | `Set.of()`, `LinkedHashMap`, regex `Pattern` cache, Streams (`filter`, `sorted`, `collect`), `Comparator` |
| `service` | `DetectionEngine.java` | `RequestValidator`, `RuleMatcher`, `DetectionEngine`, `TargetField` | Functional interfaces, lambdas, multi-pass decoding with `StringBuilder`, Streams, corroboration scoring |
| `service` | `BruteForceService.java` | `BruteForceService`, `SlidingWindow` | `synchronized` blocks (`lock`), `Iterator.remove()` safe eviction, `Optional`, regex validation |
| `service` | `TrafficPipelineService.java` | `TrafficPipelineService`, `AttackLogService`, `DashboardService`, `RequestBuffer<T>`, `TrafficProducerWorker`, `TrafficConsumerWorker`, `ExpirySweeperWorker`, `WafDecision`, `TryModeReport` | `Thread`, `Runnable`, all 6 Thread lifecycle states, daemon thread + priorities, `wait()`/`notifyAll()`, Stream `groupingBy` |
| `service` | `FilePersistenceService.java` | `FilePersistenceService`, `CsvImportResult<T>`, `TokenizedRuleParseResult`, `AuditSnapshotSummary` | `FileInputStream`/`FileOutputStream`, `FileReader`/`FileWriter`, `BufferedReader`/`BufferedWriter`, `StreamTokenizer` |
| `service` | `ThreatGateFacade.java` | `ThreatGateFacade` | Facade design pattern, dependency wiring, graceful MySQL reconnect |
| `server` | `WebApiServer.java` | `WebApiServer`, `JsonCodec` | Embedded `HttpServer`, `HttpExchange`, `StringBuilder` JSON parser/serializer, Bearer HMAC/SHA-256 auth |
| `test` | `ThreatGateTestRunner.java` | `ThreatGateTestRunner` | `String[][]` 2D payload matrix (63 cases), exception verification, concurrency & File I/O integration tests (183 assertions) |

---

## 1. Object-Oriented Programming (Classes, Objects, Constructors, `this` / `static`)

### Detailed Explanation
- **Class:** A blueprint or template describing state (fields) and behavior (methods) for entities in a domain.
- **Object:** A concrete runtime instance allocated on the heap via `new`. Each object has its own copy of instance fields (`id`, `email`, `riskScore`).
- **Constructors & Overloading:** Special blocks with the same name as the class and no return type that initialize a newly allocated object. Providing multiple constructors with different parameter lists is **constructor overloading** (e.g., default no-arg constructor vs full-field constructor).
- **`this` keyword:**
  1. Disambiguates instance fields from constructor/method parameters (`this.email = email`).
  2. Calls another overloaded constructor in the same class (`this(...)`, constructor chaining).
- **`static` keyword:** Belongs to the **class** itself rather than any individual instance.
  - `static final` constants share one constant across the entire JVM (e.g., `RuleService.DEFAULT_RULE_COUNT = 32`).
  - `static` helper methods run without needing an instance (e.g., `Models.DetectionRule.fromCsvRow(line)` or `AuthService.PasswordUtil.hashPassword(pw)`).
  - `public static class` nested classes organize cohesive helpers/models inside one container file without creating dozens of tiny `.java` files.

### Where Used in ThreatGate
- `backend/src/com/threatgate/model/Models.java`: `Models.User`, `Models.DetectionRule`, `Models.AttackLog`, `Models.BlockedIp`, `Models.InspectionRequest` (constructor chaining via `this(...)`), `Models.DashboardStats`.
- `backend/src/com/threatgate/service/ThreatGateFacade.java`: Constructor chaining `this(dataDir, configPath, examplePath, DEFAULT_SWEEPER_INTERVAL_MS)`.
- `backend/src/com/threatgate/service/AuthService.java`: `static final` default credentials and `static` `PasswordUtil` methods.

### General Syntax
```java
public class DetectionRule {
    private static final int MAX_WEIGHT = 100; // Class-level constant
    private int weight;

    public DetectionRule() {
        this(10); // Calls overloaded constructor via this(...)
    }

    public DetectionRule(int weight) {
        this.weight = Math.min(weight, MAX_WEIGHT); // 'this.weight' = instance field
    }
}
```

### Real ThreatGate Example (`Models.java` — `InspectionRequest` & `AttackLog`)
```java
// File: backend/src/com/threatgate/model/Models.java
public InspectionRequest(int orgId, String ipAddress, String method, String url, String body, String userAgent) {
    this(orgId, ipAddress, method, url, body, userAgent, "", "", 0); // Constructor chaining
}

public AttackLog(long id, int orgId, String ipAddress, String method, String path,
                 String category, int riskScore, String action, Integer matchedRuleId,
                 String userAgent, Timestamp createdAt) {
    this(id, orgId, ipAddress, method, path, category, riskScore, action,
         matchedRuleId, userAgent, "", createdAt); // Delegates to 12-arg constructor
}
```

---

## 2. Inheritance, Polymorphism, Abstraction & Interfaces

### Detailed Explanation
- **Inheritance (`extends`):** One class (subclass/child) inherits fields and methods from another class (superclass/parent) to reuse code and build an "is-a" hierarchy. Every custom ThreatGate exception inherits `getMessage()`, `getCause()`, and stack traces from `ThreatGateException extends Exception`.
- **Abstraction:** Hiding complex internal machinery behind a clear, high-level contract so callers focus on *what* an operation does rather than *how* it runs (`ThreatGateFacade` hides 5 DAOs, 6 services, and background worker threads behind clean methods like `runTryModeDemo(...)` and `getDatabaseTableCounts()`).
- **Interface (`implements`):** A pure capability contract defining abstract methods. Unlike single-parent class inheritance (`extends`), a class can implement **multiple interfaces** (`Comparable<DetectionRule>`, `Identifiable<Integer>`, `Serializable`).
- **Polymorphism ("many forms"):**
  - **Runtime (Dynamic) Polymorphism:** Calling an overridden method (`@Override`) through a parent class or interface reference (`Runnable` -> `TrafficProducerWorker`, `Thread` -> `TrafficConsumerWorker`, `Identifiable<ID>` -> `User` / `DetectionRule` / `AttackLog`).
  - **Compile-time (Static) Polymorphism:** Method/constructor overloading (two `hit(...)` methods in `SlidingWindow`, two `InspectionRequest` constructors in `Models.java`).

### Where Used in ThreatGate
- `backend/src/com/threatgate/exception/ThreatGateException.java`: All 6 custom exceptions extend `ThreatGateException`, which extends `Exception`.
- `backend/src/com/threatgate/model/Models.java`: `Models.Identifiable<ID>`, `Models.DataRepository<T, ID>`, `Models.DetectionRule` (`implements Identifiable<Integer>, Comparable<DetectionRule>, Serializable`).
- `backend/src/com/threatgate/model/GenericStore.java`: `GenericStore<T, ID> implements Models.DataRepository<T, ID>`.
- `backend/src/com/threatgate/service/TrafficPipelineService.java`: `TrafficProducerWorker implements Runnable`, `TrafficConsumerWorker extends Thread`, `ExpirySweeperWorker extends Thread` (all override `@Override public void run()`).

### General Syntax
```java
public interface Identifiable<ID> {
    ID getId();
}

public class BlockedIp implements Identifiable<Integer> {
    private int id;
    @Override
    public Integer getId() {
        return id;
    }
}
```

### Real ThreatGate Example (`Models.java` + `GenericStore.java` + `TrafficPipelineService.java`)
```java
// GenericStore treats User, DetectionRule, and AttackLog polymorphically via Identifiable<ID>
public class GenericStore<T extends Models.Identifiable<ID>, ID> implements Models.DataRepository<T, ID> {
    @Override
    public synchronized T save(T entity) {
        storage.put(entity.getId(), entity); // Runtime polymorphism calls User.getId() or DetectionRule.getId()
        return entity;
    }
}

// Worker polymorphism via Thread & Runnable in TrafficPipelineService.java
TrafficProducerWorker producerWorker = new TrafficProducerWorker(batchBuffer, requests, producerDelayMs);
Thread producerThread = new Thread(producerWorker, prefix + "-producer"); // Runnable passed to Thread
```

---

## 3. Multi-Dimensional Array Handling (`String[][]`)

### Detailed Explanation
- A 2D array (`Type[][]`) stores data in fixed-shape rows and columns (`array[row][col]`), implemented in Java as an "array of arrays."
- Compared to creating 63 separate Java test objects, a `String[][]` matrix gives compact, readable, tabular test coverage where each row represents `[HTTP Method, URL/Path, Request Body, Test Case Label]`.

### Where Used in ThreatGate
- `backend/src/com/threatgate/test/ThreatGateTestRunner.java`: `runPayloadMatrixTests()` defines `String[][] malicious` (37 attack vectors across SQLi, XSS, LFI, RCE, SSRF, SSTI, CRLF) and `String[][] benign` (25 clean traffic vectors) + 1 scanner header test = **63 automated payload assertions**.

### Real ThreatGate Example (`ThreatGateTestRunner.java`)
```java
// File: backend/src/com/threatgate/test/ThreatGateTestRunner.java
String[][] malicious = {
    {"GET", "/api/users?id=1' OR '1'='1", "", "sqli-01 quote tautology"},
    {"POST", "/comments", "<svg onload=alert(1)>", "xss-06 svg onload body"},
    {"GET", "/files?name=%252e%252e%252f%252e%252e%252fetc/passwd", "", "lfi-03 double encoded"},
    {"GET", "/ping?host=127.0.0.1;cat /etc/passwd", "", "rce-01 semicolon cat"},
    {"GET", "/fetch?url=http://169.254.169.254/latest/meta-data/", "", "ssrf-01 cloud metadata"}
};

for (String[] row : malicious) {
    InspectionResult result = engine.inspect(
            new InspectionRequest(1, "10.9.9.9", row[0], row[1], row[2], "Mozilla/5.0"),
            rules, compiled);
    assertCondition(result.isBlocked(), "Matrix BLOCK [" + row[3] + "]");
}
```

---

## 4. String Immutability, String Pool, `StringBuilder` / `StringBuffer` & Wrapper Classes

### Detailed Explanation
- **String Immutability & String Pool:** Once a `String` object is created in Java, its characters can never be modified; any `.trim()`, `.toLowerCase()`, or concatenation allocates a new `String`. String literals like `"sqli"` or `"blocked"` are stored once in the **JVM String Pool** to save memory. Because immutable `String` values cannot change mid-request, WAF URLs and regex patterns are inherently safe against accidental mutation across threads.
- **`StringBuilder` vs `StringBuffer`:**
  - `StringBuilder`: Fast, non-synchronized mutable character buffer — ideal inside single-threaded loops or per-request local variables (`DetectionEngine.decodeOnce()`, `WebApiServer.JsonCodec.stringify()`, `Models.CsvCodec.parseRow()`).
  - `StringBuffer`: Synchronized (thread-safe) version of `StringBuilder`, used when multiple threads append to one shared buffer.
- **Wrapper Classes (`Integer`, `Long`, `Boolean`):**
  - Primitive types (`int`, `long`, `boolean`) cannot be placed directly in generic collections (`List<Integer>`, `Map<Integer, Pattern>`) and cannot be `null` (for example, `AttackLog.matchedRuleId` is `Integer` because clean `allowed` requests have `null` matched rule ID in MySQL).
  - Utility methods parse text input safely (`Integer.parseInt()`, `Long.parseLong()`, `Boolean.parseBoolean()`), with autoboxing/unboxing converting automatically where appropriate.

### Where Used in ThreatGate
- `backend/src/com/threatgate/service/DetectionEngine.java`: `decodeOnce()` & `replaceHexCodes()` build decoded attack payloads using `StringBuilder`, preventing quadratic string reallocation during 6 rounds of URL/HTML unescaping.
- `backend/src/com/threatgate/server/WebApiServer.java`: `JsonCodec` serializes JSON responses with `StringBuilder` and parses CLI ports/query numbers using `Integer.parseInt(...)`.
- `backend/src/com/threatgate/model/Models.java`: `AttackLog` uses `Integer matchedRuleId` (nullable FK in DB) and `GenericStore.Identifiable<Long>`; `Models.CsvCodec` parses rows with `StringBuilder`, `StringJoiner`, and `Long.parseLong(...)`.
- `backend/src/com/threatgate/app/Main.java`: Uses `Integer.parseInt(...)` to validate menu options `[1-8]` and HTTP ports `[0-599]`.

### Real ThreatGate Example (`DetectionEngine.java` & `WebApiServer.java`)
```java
// File: backend/src/com/threatgate/service/DetectionEngine.java
private String replaceHexCodes(Pattern pattern, String input, int radix) {
    Matcher matcher = pattern.matcher(input);
    StringBuilder sb = new StringBuilder(); // Mutable buffer avoids repeated String allocation
    while (matcher.find()) {
        String replacement = safeCharFromCode(matcher.group(1), radix);
        matcher.appendReplacement(sb, Matcher.quoteReplacement(replacement));
    }
    matcher.appendTail(sb);
    return sb.toString();
}

// Nullable wrapper class Integer for MySQL NULL matched_rule_id in ThreatGateDao.java
int rawRuleId = rs.getInt("matched_rule_id");
Integer matchedRuleId = rs.wasNull() ? null : rawRuleId;
```

---

## 5. Exception Handling (`try`/`catch`/`finally`, Multi-Catch, `throw`/`throws`, Propagation & Custom Exceptions)

### Detailed Explanation
- **Checked vs Unchecked Exceptions:**
  - **Checked Exceptions (`extends Exception`):** Compiler requires callers to catch or declare `throws`. Used for recoverable domain/I/O failures: wrong password (`AuthenticationException`), DB down (`DatabaseException`), missing ID (`EntityNotFoundException`), invalid regex (`InvalidDataException`), or insufficient role (`UnauthorizedRoleException`).
  - **Unchecked Exceptions (`extends RuntimeException`):** Compiler does not force `throws`; used for programmer/parsing errors (`IllegalArgumentException`, `NumberFormatException`, `PatternSyntaxException`).
- **`try` / `catch` / `finally` & `try-with-resources`:**
  - `finally` always runs (e.g., `Main.java` shuts down the daemon thread and closes `Scanner` inside `finally`).
  - `try (Connection conn = ...; PreparedStatement ps = ...)` (**try-with-resources**) automatically closes `AutoCloseable` JDBC and File I/O resources even when an exception occurs.
- **Multi-catch (`catch (A | B e)`):** Catches multiple unrelated or sibling exceptions in one block without duplicating error-logging code.
- **Exception Propagation (`throw` / `throws`):** Low-level DAOs catch `SQLException` and `throw new DatabaseException(...)`, propagating the failure cleanly up to `WebApiServer.handleApi()` (which maps each exception class to its proper HTTP status: `401`, `403`, `404`, `400`, or `500`) or `Main.java` (which prints `[DB ERROR]` instead of crashing).

### Where Used in ThreatGate
- `backend/src/com/threatgate/exception/ThreatGateException.java`: Root checked exception and all 6 static nested subclasses.
- `backend/src/com/threatgate/app/Main.java`: Multi-catch `catch (AuthenticationException | DatabaseException e)` in `handleQuickTryMode()`, `catch (UnauthorizedRoleException | DatabaseException e)` in `handleViewSecuritySummary()`, and `finally` cleanup in `main()`.
- `backend/src/com/threatgate/server/WebApiServer.java`: Central exception-to-HTTP-status mapper inside `handleApi()`.
- `backend/src/com/threatgate/db/ThreatGateDao.java`: `try-with-resources` on all JDBC `Connection`, `PreparedStatement`, and `ResultSet` objects; translates MySQL duplicate key error `1062` / SQLState `23*` into `InvalidDataException`.

### Real ThreatGate Example (`ThreatGateException.java` & `WebApiServer.java`)
```java
// Custom checked exception hierarchy (backend/src/com/threatgate/exception/ThreatGateException.java)
public static class UnauthorizedRoleException extends ThreatGateException {
    @Serial
    private static final long serialVersionUID = 1L;
    private final String requiredRole;
    private final String actualRole;

    public UnauthorizedRoleException(String requiredRole, String actualRole) {
        super(String.format("Forbidden: requires '%s' role, current role is '%s'.",
                requiredRole, actualRole != null ? actualRole : "none"));
        this.requiredRole = requiredRole;
        this.actualRole = actualRole != null ? actualRole : "none";
    }
}

// Exception propagation & HTTP status mapping (backend/src/com/threatgate/server/WebApiServer.java)
try {
    dispatchRoute(path, method, exchange, actor);
} catch (AuthenticationException e) {
    sendError(exchange, 401, e.getMessage());
} catch (UnauthorizedRoleException e) {
    sendError(exchange, 403, e.getMessage());
} catch (EntityNotFoundException e) {
    sendError(exchange, 404, e.getMessage());
} catch (InvalidDataException | IllegalArgumentException e) { // Multi-catch!
    sendError(exchange, 400, e.getMessage());
} catch (DatabaseException e) {
    sendError(exchange, 500, e.getMessage());
}
```

---

## 6. Java Collections Framework (`List`, `Set`, `Map`, `Queue`/`Deque`, `Iterator`, `Comparable`/`Comparator`)

### Detailed Explanation
Choosing the right collection gives both speed and clean semantics:

| Collection | Core Property / Structure | Why & Where ThreatGate Chooses It |
| :--- | :--- | :--- |
| **`ArrayList`** | Resizable array, O(1) random access | Ordered rules, query rows, match lists (`RuleService`, `DetectionEngine`, `ThreatGateDao`) |
| **`LinkedList`** | Doubly-linked list, O(1) head/tail operations (`Queue`/`Deque`) | FIFO bounded buffer in `TrafficPipelineService.RequestBuffer<T>` (`addLast()` / `removeFirst()`) |
| **`HashSet` / `Set.of`** | O(1) uniqueness check | Constant valid rule categories (`"sqli"`, `"xss"`, `"path_traversal"`, `"other"`) in `RuleService` and `FilePersistenceService` |
| **`LinkedHashSet`** | Unique elements + preserves insertion order | Preserves canonical table ordering while merging `SHOW TABLES` results in `SchemaInitializer.countAllTables()` |
| **`TreeSet` / `TreeMap`** | Always sorted by natural order or `Comparator` | Sorted set/map concepts when keys must stay alphabetically/numerically ordered |
| **`HashMap` / `LinkedHashMap`** | Key-value lookup (O(1)); `LinkedHashMap` also preserves insertion order | `GenericStore` storage map, `RuleService.compiledPatterns` regex cache, `WebApiServer.activeTokens`, `BruteForceService.SlidingWindow`, `SchemaInitializer` table row counts |
| **`Iterator`** | Safe cursor supporting `.remove()` during iteration | Safe eviction of expired sliding-window entries inside `BruteForceService.SlidingWindow.sweep()` without `ConcurrentModificationException` |
| **`Comparable` vs `Comparator`** | `Comparable` = natural order inside class (`compareTo`); `Comparator` = external/custom sort logic | `Models.DetectionRule` & `Models.AttackLog` implement `Comparable<T>`; `DashboardService` & `AttackLogService` use multi-level `Comparator.comparingInt(...).reversed()` |

### Real ThreatGate Example (`BruteForceService.java`, `Models.java` & `SchemaInitializer.java`)
```java
// 1. Safe Iterator removal during loop (BruteForceService.SlidingWindow)
Iterator<Map.Entry<String, List<Long>>> iterator = hits.entrySet().iterator();
while (iterator.hasNext()) {
    Map.Entry<String, List<Long>> entry = iterator.next();
    List<Long> timestamps = entry.getValue();
    if (timestamps.isEmpty() || timestamps.get(timestamps.size() - 1) <= cutoff) {
        iterator.remove(); // Safe! Calling hits.remove(...) in for-each would crash
        removed++;
    }
}

// 2. Comparable natural ordering (Models.DetectionRule) + Comparator custom sort (AttackLogService)
@Override
public int compareTo(DetectionRule other) {
    return Integer.compare(this.id, other.id);
}

// Multi-criteria descending risk score sort:
logs.stream()
    .sorted(Comparator.comparingInt(AttackLog::getRiskScore).reversed()
            .thenComparing(Comparator.comparingLong(AttackLog::getId).reversed()))
    .limit(safeLimit)
    .collect(Collectors.toList());
```

---

## 7. Multithreading & Concurrency (Processes vs Threads, Lifecycle, Priorities & Daemon Threads)

### Detailed Explanation
- **Program vs Process vs Thread:**
  - A **Program** is compiled `.class`/`.jar` files on disk.
  - A **Process** is an OS-isolated running JVM instance with its own heap and memory space.
  - A **Thread** is an independent execution path inside that process sharing the same heap (`GenericStore`, `RuleService`, DAOs) while keeping its own call stack.
- **Concurrency vs Parallelism:**
  - **Concurrency:** Structuring multiple independent tasks to overlap and make progress together (e.g., handling HTTP API requests + background block expiry sweeping + producer/consumer pipelines).
  - **Parallelism:** Literally executing multiple threads at the exact same instant across multiple CPU cores (`4` `TrafficConsumerWorker` threads simultaneously inspecting Try Mode requests).
- **`Thread` vs `Runnable`:**
  - Extending `Thread` (`class TrafficConsumerWorker extends Thread`) specializes a thread directly; implementing `Runnable` (`class TrafficProducerWorker implements Runnable`) separates task logic from the thread runner so the class stays free to extend another base class.
  - Always call `thread.start()` (allocates a new OS call stack and enters `RUNNABLE`); calling `run()` directly just executes synchronously on the caller's thread!
  - `sleep(ms)` pauses the current thread for a fixed time (`TIMED_WAITING`), `join()` makes the caller wait until the worker finishes (`TERMINATED`), and `interrupt()` cleanly signals workers to stop sleeping and exit.
- **Daemon Threads & Priorities:**
  - A **daemon thread** (`setDaemon(true)`) runs background maintenance (`ExpirySweeperWorker` purging expired bans every 30s) and automatically exits when the user quits the CLI so the JVM never hangs.
  - Priorities range from `Thread.MIN_PRIORITY` (1, used for `ExpirySweeperWorker`) to `Thread.MAX_PRIORITY` (10, used for `TrafficConsumerWorker`).
- **All 6 Thread States (`Thread.State`) Verified in ThreatGate:**
  1. `NEW` — `new Thread(...)` created before `.start()`.
  2. `RUNNABLE` — actively executing or ready on CPU after `.start()`.
  3. `BLOCKED` — waiting to acquire a `synchronized` intrinsic lock held by another thread.
  4. `WAITING` — parked inside `wait()` / `join()` until another thread calls `notifyAll()`.
  5. `TIMED_WAITING` — sleeping inside `Thread.sleep(intervalMs)`.
  6. `TERMINATED` — finished `run()` and completed lifecycle.

### Where Used in ThreatGate
- `backend/src/com/threatgate/service/TrafficPipelineService.java`:
  - `TrafficProducerWorker implements Runnable`
  - `TrafficConsumerWorker extends Thread` (`Thread.MAX_PRIORITY`)
  - `ExpirySweeperWorker extends Thread` (`setDaemon(true)`, `Thread.MIN_PRIORITY`)
  - `runConcurrentBatch(...)` (1 producer + 4 parallel consumers for 500-request Try Mode)
  - `captureThreadLifecycleReport()` (live observation test verifying all 6 `Thread.State` values, asserted by `Test 7.4` in `ThreatGateTestRunner.java`).

### Real ThreatGate Example (`TrafficPipelineService.java`)
```java
// File: backend/src/com/threatgate/service/TrafficPipelineService.java
public static final class ExpirySweeperWorker extends Thread {
    public ExpirySweeperWorker(String name, BruteForceService bruteForceService, long intervalMs) {
        super(name);
        this.bruteForceService = bruteForceService;
        this.intervalMs = Math.max(50L, intervalMs);
        setDaemon(true);              // Never blocks JVM shutdown
        setPriority(Thread.MIN_PRIORITY); // Low background priority
    }

    @Override
    public void run() {
        while (running && !isInterrupted()) {
            try {
                Thread.sleep(intervalMs); // Enters TIMED_WAITING
                recordSweep(bruteForceService.purgeExpired());
            } catch (InterruptedException e) {
                interrupt();
            } catch (DatabaseException ignored) { }
        }
    }
}
```

---

## 8. Synchronization, Intrinsic Locks & Inter-Thread Communication (`wait()` / `notifyAll()`)

### Detailed Explanation
- **Race Condition & Critical Section:** When two threads read and modify shared state concurrently (e.g., two workers incrementing a hit counter or modifying `RuleService.compiledPatterns`), updates can overwrite each other or leave collections half-written. The protected code block accessing shared mutable state is called a **critical section**.
- **Intrinsic Locks (`synchronized`):** Every Java object has a built-in monitor lock. Only one thread can hold an object's lock at a time:
  - **`synchronized` method:** Locks `this` (e.g., `GenericStore.save`, `AttackLogService.recordLog`, `RuleService.updateRule`).
  - **`synchronized (lock)` block:** Locks a private dedicated monitor object (`private final Object lock = new Object()` in `BruteForceService.SlidingWindow`) so external code cannot accidentally lock on `this`.
- **Atomicity & Visibility (`volatile`):**
  - `synchronized` guarantees both **atomicity** (all-or-nothing execution of the block) and **memory visibility** (changes flush to main memory when releasing the lock).
  - `volatile boolean running = true;` ensures worker stop flags become immediately visible across CPU cores without caching stale values.
- **Guarded Blocks & Producer-Consumer (`wait()` / `notifyAll()`):**
  - `TrafficPipelineService.RequestBuffer<T>` is a bounded buffer (capacity 64) connecting `TrafficProducerWorker` and 4 `TrafficConsumerWorker` threads.
  - Inside a **`while`** loop (never `if`, to guard against spurious wakeups), if the queue is full (`queue.size() >= capacity && !closed`), the producer calls `wait()`, **releasing the intrinsic lock** and sleeping until a consumer removes an item and calls `notifyAll()`. Likewise, empty consumers call `wait()` until the producer adds an item or calls `close()`.

### Where Used in ThreatGate
- `backend/src/com/threatgate/service/TrafficPipelineService.java`: `RequestBuffer<T>` (`produce()`, `consume()`, `close()`).
- `backend/src/com/threatgate/service/BruteForceService.java`: `SlidingWindow` (`synchronized (lock)`), `blockIp()`, `unblockIp()`, `purgeExpired()`.
- `backend/src/com/threatgate/model/GenericStore.java` & `backend/src/com/threatgate/service/RuleService.java`: Thread-safe rule reloading and pattern cache updates.
- `backend/src/com/threatgate/test/ThreatGateTestRunner.java`: `Test 7.2` spawns **8 concurrent threads x 25 requests = 200 logs** and asserts zero race-condition log loss.

### Real ThreatGate Example (`TrafficPipelineService.RequestBuffer<T>`)
```java
// File: backend/src/com/threatgate/service/TrafficPipelineService.java
public synchronized void produce(T item) throws InterruptedException {
    while (queue.size() >= capacity && !closed) { // Guarded block MUST use 'while'
        wait(); // Releases monitor lock until consumer frees space
    }
    if (closed) {
        return;
    }
    queue.addLast(item);
    notifyAll(); // Wakes waiting TrafficConsumerWorker threads
}

public synchronized T consume() throws InterruptedException {
    while (queue.isEmpty() && !closed) {
        wait();
    }
    if (queue.isEmpty()) {
        return null;
    }
    T item = queue.removeFirst();
    notifyAll(); // Wakes waiting producer thread
    return item;
}
```

---

## 9. JDBC & MySQL Database Programming (Architecture, `PreparedStatement`, CRUD, `ResultSet`, `SHOW TABLES`)

### Detailed Explanation
- **JDBC (Java Database Connectivity):** Standard Java API (`java.sql.*`) letting Java applications communicate portably with relational databases via vendor drivers (**MySQL Connector/J 8.x/26.x**).
- **Connection Lifecycle:**
  1. **Load Driver:** `Class.forName("com.mysql.cj.jdbc.Driver")` registers the MySQL JDBC driver.
  2. **Open Connection:** `DriverManager.getConnection(url, user, password)` connects over TCP/3306 (with 15s login timeout).
  3. **`Statement` vs `PreparedStatement`:**
     - `Statement` executes fixed/trusted SQL DDL (`CREATE TABLE IF NOT EXISTS ...`, `SHOW TABLES`).
     - `PreparedStatement` pre-compiles SQL with `?` placeholders and binds parameters safely (`setString`, `setInt`, `setTimestamp`, `setNull`), making **SQL injection inside DB queries impossible** (tested by `Test 13.3`, where logging in with `admin@threatgate.dev' OR '1'='1` fails safely).
  4. **`executeQuery()` vs `executeUpdate()`:**
     - `executeQuery()` runs `SELECT` / `SHOW TABLES` and returns a `ResultSet` cursor (`while (rs.next())`).
     - `executeUpdate()` runs `INSERT` / `UPDATE` / `DELETE` / DDL and returns affected row count; paired with `Statement.RETURN_GENERATED_KEYS` to read auto-increment IDs (`getGeneratedKeys()`).
  5. **Resource Management & Object Mapping:** Every `Connection`, `PreparedStatement`, and `ResultSet` opens inside `try-with-resources` and maps relational columns (`rs.getInt("id")`, `rs.getTimestamp("created_at")`) into `Models.User`, `Models.DetectionRule`, `Models.AttackLog`, etc.

### Where Used in ThreatGate
- `backend/src/com/threatgate/db/DatabaseManager.java`: `DatabaseConfig`, `DatabaseConnection` (`loadDriver()`, `getConnection()`, `ensureDatabaseExists()`), `JdbcTemplateHelper` (`queryForList()`, `queryForOptional()`).
- `backend/src/com/threatgate/db/SchemaInitializer.java`: Creates all 5 tables (`orgs`, `users`, `rules`, `attack_logs`, `blocked_ips`), runs an idempotent `DatabaseMetaData.getColumns` check to auto-add `request_body` if missing, and implements `countAllTables()` using live `SHOW TABLES` + validated `SELECT COUNT(*)`.
- `backend/src/com/threatgate/db/ThreatGateDao.java`: Full JDBC CRUD across `OrgDao`, `UserDao`, `RuleDao`, `AttackLogDao`, `BlockedIpDao`.

### Real ThreatGate Example (`ThreatGateDao.java` & `SchemaInitializer.java`)
```java
// Parameterized PreparedStatement SELECT (ThreatGateDao.UserDao)
public Optional<User> findByEmail(String email) throws DatabaseException {
    String sql = "SELECT id, org_id, email, password_hash, role, created_at FROM users WHERE email = ?";
    try (Connection connection = databaseConnection.getConnection()) {
        return JdbcTemplateHelper.queryForOptional(
                connection,
                sql,
                st -> st.setString(1, email.trim().toLowerCase()), // Safe '?' binding
                UserDao::mapRow
        );
    } catch (SQLException e) {
        throw new DatabaseException("Failed to find user by email: " + e.getMessage(), e);
    }
}

// Live MySQL schema inspection via SHOW TABLES (SchemaInitializer.countAllTables)
try (ResultSet showRs = statement.executeQuery("SHOW TABLES")) {
    while (showRs.next()) {
        String tableName = showRs.getString(1);
        if (tableName != null && tableName.matches("^[a-zA-Z0-9_]+$")) {
            discovered.add(tableName.toLowerCase());
        }
    }
}
```

---

## 10. Lambda Expressions, Functional Interfaces, Method References & Stream API

### Detailed Explanation
- **Functional Interface (`@FunctionalInterface`):** An interface with **exactly one abstract method** (e.g., `Predicate<T>`, `Function<T, R>`, or ThreatGate's custom `RowMapper<T>`, `StatementBinder`, `RequestValidator`, `RuleMatcher`).
- **Lambda Expression:** Anonymous function implementing a functional interface cleanly (`rule -> rule.isActive()`).
- **Method Reference (`Class::method`):** Shorthand when a lambda just delegates to an existing method (`AttackLog::isBlocked`, `AttackLog::getIpAddress`, `RuleDao::mapRow`).
- **Stream API (`collection.stream()`):** Declarative pipeline for processing collections without manual index loops:
  - **Laziness:** Intermediate operations (`filter`, `map`, `sorted`, `distinct`, `skip`, `limit`) do not execute until a **terminal operation** (`collect`, `count`, `toList`, `forEach`) pulls results through the pipeline.

### Where Used in ThreatGate
- **Custom Functional Interfaces:** `DatabaseManager.RowMapper<T>`, `DatabaseManager.StatementBinder`, `DetectionEngine.RequestValidator`, `DetectionEngine.RuleMatcher`.
- **Stream Pipelines:**
  - `RuleService.java`: `listRules()`, `getActiveRules()`, `filterRulesByCategory()`.
  - `TrafficPipelineService.AttackLogService`: `getPagedLogs()` (`filter` -> `skip` -> `limit`), `getDistinctBlockedIps()` (`filter` -> `map` -> `distinct` -> `sorted`), `getTopHighRiskLogs()`.
  - `TrafficPipelineService.DashboardService`: `getStats()` (`Collectors.groupingBy(AttackLog::getCategory, Collectors.counting())` and hourly `TimelineBucket` aggregation).
  - `Main.java`: `handleViewRecentLogs()` uses `logs.stream().filter(pipeline::isStatelessDecisionReproducible).limit(15).toList()`.

### Real ThreatGate Example (`DetectionEngine.java` & `TrafficPipelineService.java`)
```java
// 1. Custom @FunctionalInterface + Lambda in DetectionEngine.java
@FunctionalInterface
public interface RuleMatcher {
    boolean matches(DetectionRule rule, String normalizedText);
}

RuleMatcher matcher = (rule, normalizedText) -> {
    Pattern p = compiledPatterns.get(rule.getId());
    return p != null && p.matcher(normalizedText).find();
};

// 2. Lazy Stream pipeline with groupingBy & counting in DashboardService
Map<String, Long> categoryMap = orgLogs.stream()
        .filter(log -> log.getCreatedAt() != null && log.getCreatedAt().getTime() >= dayAgo)
        .collect(Collectors.groupingBy(AttackLog::getCategory, Collectors.counting()));
```

---

## 11. Generics & Bounded Wildcards (`<T>`, `<>`, `? extends`, `? super`)

### Detailed Explanation
- **Generic Classes & Interfaces:** Parameterize types (`GenericStore<T, ID>`, `Models.DataRepository<T, ID>`, `RequestBuffer<T>`, `CsvImportResult<T>`) so the compiler catches wrong types at compile time instead of failing with `ClassCastException` at runtime.
- **Diamond Operator (`<>`):** Automatically infers generic arguments on the right-hand side (`new GenericStore<>()`, `new LinkedHashMap<>()`).
- **Bounded Type Parameters (`<T extends Models.Identifiable<ID>, ID>`):** Restricts `T` so `GenericStore` guarantees every entity has `.getId()`.
- **Bounded Wildcards (PECS — Producer `extends`, Consumer `super`):**
  - **Upper Bounded (`? extends T`):** Read safely from a producer collection (e.g., `countAll(List<? extends Models.Identifiable<?>> items)` accepts `List<User>`, `List<AttackLog>`, or `List<DetectionRule>`).
  - **Lower Bounded (`? super T`):** Write safely into a consumer destination or accept general predicates/functions (`copyTo(List<? super T> destination)` accepts `List<Object>`, `Predicate<? super T>`, `Function<? super T, ? extends R>`).

### Where Used in ThreatGate
- `backend/src/com/threatgate/model/GenericStore.java`: `GenericStore<T extends Models.Identifiable<ID>, ID>` (`filterAndMap`, `copyTo`, `saveAll`, `countAll`).
- `backend/src/com/threatgate/model/Models.java`: `Models.Identifiable<ID>`, `Models.DataRepository<T extends Identifiable<ID>, ID>`.
- `backend/src/com/threatgate/db/DatabaseManager.java`: `JdbcTemplateHelper.<T>queryForList(...)` and `<T>queryForOptional(...)` (generic methods).
- `backend/src/com/threatgate/service/TrafficPipelineService.java`: `RequestBuffer<T>`.
- `backend/src/com/threatgate/service/FilePersistenceService.java`: `CsvImportResult<T>`.

### Real ThreatGate Example (`GenericStore.java` & `DatabaseManager.java`)
```java
// Generic method with lower/upper bounded wildcards (GenericStore.java)
public synchronized <R> List<R> filterAndMap(
        Predicate<? super T> predicate,
        Function<? super T, ? extends R> mapper) {
    return storage.values().stream()
            .filter(predicate)
            .map(mapper)
            .collect(Collectors.toList());
}

public static int countAll(List<? extends Models.Identifiable<?>> items) {
    return items != null ? items.size() : 0;
}
```

---

## 12. File Handling & I/O Streams (`FileInputStream`/`OutputStream`, `FileReader`/`Writer`, `StreamTokenizer`, CSV)

### Detailed Explanation
- **Byte Streams (`FileInputStream` / `FileOutputStream`):** Read and write raw 8-bit bytes for binary formats or exact byte-for-byte file copying without character encoding translation (`TGAUDIT1` binary audit snapshots + `copyFileByteByByte`).
- **Character Streams (`FileReader` / `FileWriter` + `BufferedReader` / `BufferedWriter`):** Read and write text encoded in `UTF-8`, buffering lines cleanly (`readLine()`, `newLine()`) for CSV rule export/import.
- **`StreamTokenizer`:** Lexical scanner that tokenizes text streams into words (`TT_WORD`), numbers (`TT_NUMBER`), quoted strings (`'"'`), and line endings (`TT_EOL`) — used to parse custom rule definitions like `RULE sqli 75 "pattern" "description"`.
- **File Handling + Collections Validation:** Invalid/corrupt CSV or token rows are caught and counted (`skippedCount`) instead of aborting the whole import, returning structured validated collections.

### Where Used in ThreatGate
- `backend/src/com/threatgate/service/FilePersistenceService.java`:
  - `exportRulesToCsv()` / `importRulesFromCsv()` (character streams + `Models.CsvCodec` + `CsvImportResult<DetectionRule>` collection return).
  - `writeBinaryAuditSnapshot()` / `readBinaryAuditSnapshot()` / `copyFileByteByByte()` (`FileOutputStream` / `FileInputStream`).
  - `writeSampleTokenizedRulesFile()` / `parseTokenizedRulesFile()` (`FileWriter` / `FileReader` + `StreamTokenizer`).
- `backend/src/com/threatgate/db/DatabaseManager.java`: `DatabaseConfig.load()` (`FileInputStream` + `Properties`) and `saveToFile()` (`FileOutputStream` + `Properties`).
- Verified in `ThreatGateTestRunner.runFileIoTests()` (`Tests 8.1–8.4`).

### Real ThreatGate Example (`FilePersistenceService.java`)
```java
// File: backend/src/com/threatgate/service/FilePersistenceService.java

// 1. Character stream CSV import skipping malformed lines cleanly
try (BufferedReader reader = new BufferedReader(new FileReader(source, StandardCharsets.UTF_8))) {
    String line;
    int lineNumber = 0;
    while ((line = reader.readLine()) != null) {
        lineNumber++;
        String trimmed = line.trim();
        if (trimmed.isEmpty() || trimmed.startsWith("#") || (lineNumber == 1 && trimmed.startsWith("id,"))) {
            continue;
        }
        try {
            parsed.add(parser.apply(trimmed));
        } catch (RuntimeException e) {
            skipped++; // Validation isolates corrupt CSV rows
        }
    }
}

// 2. Byte-stream copy using 4KB buffer
try (FileInputStream input = new FileInputStream(source);
     FileOutputStream output = new FileOutputStream(destination)) {
    byte[] buffer = new byte[4096];
    int bytesRead;
    while ((bytesRead = input.read(buffer)) != -1) {
        output.write(buffer, 0, bytesRead);
        totalBytes += bytesRead;
    }
}
```

---

## Top 10 Viva Quick-Fire Questions & Answers

1. **Why did ThreatGate consolidate the backend into 16 `.java` files?**
   Tightly related helpers (`ThreatGateException` subclasses, `Models` DTOs, `ThreatGateDao` JDBC DAOs, `DatabaseManager`, `JsonCodec` inside `WebApiServer`) are grouped as `public static` nested classes inside cohesive container files, cutting file clutter by 70% while keeping strict encapsulation and zero package bloat.
2. **Why use `PreparedStatement` instead of string concatenation (`Statement`) for logins and logs?**
   `PreparedStatement` sends SQL structure and parameter values separately to MySQL, neutralizing SQL injection even inside `/login` (`Test 13.3` specifically tests `admin@threatgate.dev' OR '1'='1`).
3. **Why does `RequestBuffer` use `while (...) wait();` instead of `if (...) wait();`?**
   If multiple consumer/producer threads wake together (or experience a spurious wakeup), `while` re-checks the buffer condition before inserting or removing, preventing overflow or `NoSuchElementException`.
4. **Why is `ExpirySweeperWorker` marked `setDaemon(true)`?**
   So the background sweep thread automatically terminates when the main interactive CLI thread exits, instead of keeping the JVM hung indefinitely.
5. **What is the difference between `String` and `StringBuilder` in `DetectionEngine`?**
   `DetectionEngine` runs up to 6 URL/HTML unescape loops per request field; `StringBuilder` modifies a single buffer in place rather than allocating dozens of discarded intermediate `String` objects.
6. **Why does `GenericStore` use `Predicate<? super T>` instead of `Predicate<T>`?**
   Following PECS (Consumer `super`), it allows passing a general predicate (e.g., `Predicate<Object>` or `Predicate<Models.Identifiable<Integer>>`) when filtering a `GenericStore<DetectionRule, Integer>`.
7. **Where do all 6 Thread states (`NEW` to `TERMINATED`) get proven?**
   `TrafficPipelineService.captureThreadLifecycleReport()` creates probe threads demonstrating every state and is automatically verified on every `./test-backend.sh` run (`Test 7.4`).
8. **How does `SchemaInitializer.countAllTables()` avoid SQL injection if table names are dynamic?**
   Every identifier returned by `SHOW TABLES` is validated against `^[a-zA-Z0-9_]+$` before being wrapped in MySQL backticks.
9. **What happens if MySQL goes down mid-inspection?**
   `DatabaseConnection` throws `ThreatGateException.DatabaseException`; `TrafficPipelineService.processSingleRequest()` catches it and fails closed with `HTTP 503 Blocked by default` (`Test 9.7`), never silently allowing uninspected traffic.
10. **What proves Stream API laziness and functional interfaces in ThreatGate?**
    `AttackLogService.getPagedLogs()` chains `filter()` -> `skip()` -> `limit()` before `collect()`, and `DetectionEngine` defines custom `@FunctionalInterface` contracts (`RequestValidator`, `RuleMatcher`) implemented via lambdas.
