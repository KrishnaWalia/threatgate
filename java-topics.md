# ThreatGate Backend — Core Java Syllabus Topics Explained Simply

Every Core Java topic in the syllabus is explained below in **simple words**, with **syntax** and **exact examples from ThreatGate (`backend/src/com/threatgate/`)**.

---

## 1. Object-Oriented Programming (Classes, Objects, Constructors, `this` / `static`)

- **Simple words:** A **class** is a blueprint; an **object** is a real instance created with `new`. A **constructor** initializes fields when an object is created. `this` refers to the current object; `static` belongs to the class itself rather than one object.
- **Where in ThreatGate:** `User`, `DetectionRule`, `AttackLog`, `BlockedIp`, `InspectionRequest`, `RuleService`.
- **Syntax:**
```java
public class DetectionRule implements Identifiable<Integer> {
    private static final int MAX_WEIGHT = 100;
    private int id;
    private String category;
    private int weight;

    public DetectionRule(int id, String category, int weight) {
        this.id = id;
        this.category = category;
        this.weight = weight;
    }

    public static boolean isValidWeight(int w) {
        return w >= 1 && w <= MAX_WEIGHT;
    }
}
```

---

## 2. Inheritance, Polymorphism, Abstraction & Interfaces

- **Simple words:**
  - **Inheritance (`extends`)**: A child class reuses fields and methods of a parent class (for example, all custom exceptions extend `Exception`).
  - **Interfaces (`implements`)**: A contract specifying *what* methods a class must provide without dictating *how* (`Identifiable<ID>`, `DataRepository<T, ID>`, `Runnable`).
  - **Polymorphism**: Treating different objects uniformly through a shared interface/supertype (calling `rule.getId()` or `worker.run()` without knowing the concrete subtype).
- **Where in ThreatGate:** `Identifiable<ID>`, `DataRepository<T extends Identifiable<ID>, ID>`, `GenericStore<T, ID>`, `TrafficProducerWorker implements Runnable`, `TrafficConsumerWorker extends Thread`.
- **Syntax:**
```java
public interface Identifiable<ID> {
    ID getId();
    void setId(ID id);
}

public class BlockedIp implements Identifiable<Integer> {
    private int id;
    @Override public Integer getId() { return id; }
    @Override public void setId(Integer id) { this.id = id; }
}
```

---

## 3. Multi-Dimensional Array Handling (`String[][]`)

- **Simple words:** A 2D array is a table of rows and columns (`rows[i][j]`), ideal for storing structured test cases or matrix datasets.
- **Where in ThreatGate:** `ThreatGateTestRunner.runPayloadMatrixTests()` stores `[method, url, body, label]` rows in `String[][] malicious` and `String[][] benign` (63 test vectors).
- **Syntax:**
```java
String[][] matrix = {
    {"GET", "/api/users?id=1' OR '1'='1", "", "sqli quote tautology"},
    {"GET", "/search?q=hello", "", "benign search"}
};
for (String[] row : matrix) {
    String method = row[0];
    String url = row[1];
}
```

---

## 4. String Immutability, String Pool, `StringBuilder` & Wrapper Classes

- **Simple words:**
  - **String immutability & pool:** `String` objects cannot be changed once created; string literals (`"sqli"`) are reused from the JVM String Pool.
  - **`StringBuilder`:** Mutable buffer for building strings efficiently inside loops without creating thousands of temporary `String` objects (`StringBuffer` is the synchronized thread-safe version).
  - **Wrapper classes (`Integer`, `Long`, `Boolean`):** Object versions of primitives (`int`, `long`, `boolean`) needed for Generics (`List<Integer>`) and parsing (`Integer.parseInt("4000")`).
- **Where in ThreatGate:** `DetectionEngine.java`, `CsvCodec.java`, `JsonCodec.java`, `Main.java`.
- **Syntax:**
```java
StringBuilder sb = new StringBuilder();
for (String field : fields) {
    sb.append(field).append(',');
}
int port = Integer.parseInt("4000");
```

---

## 5. Exception Handling (`try`/`catch`/`finally`, Multi-Catch, `throw`/`throws`, Custom Exceptions)

- **Simple words:**
  - **Checked exceptions** (extend `Exception`) force callers to handle failures (`DatabaseException`, `AuthenticationException`).
  - **Unchecked exceptions** (extend `RuntimeException`) represent programming/runtime bugs (`NumberFormatException`, `NullPointerException`).
  - **`try-with-resources`** automatically closes JDBC `Connection`, `PreparedStatement`, and file streams even if an error occurs.
  - **Multi-catch** handles multiple exception types cleanly in one `catch (A | B e)` block.
- **Where in ThreatGate:** `backend/src/com/threatgate/exception/` (`AuthenticationException`, `UnauthorizedRoleException`, `EntityNotFoundException`, `InvalidDataException`, `DatabaseException`, `IpBlockedException`).
- **Syntax:**
```java
public class AuthenticationException extends Exception {
    public AuthenticationException(String message) {
        super(message);
    }
}

try {
    user = authService.login(email, password);
} catch (AuthenticationException | DatabaseException e) {
    System.err.println(e.getMessage());
}
```

---

## 6. Java Collections Framework (`List`, `Set`, `Map`, `Deque`, `Comparator`)

- **Simple words:** Choosing the right container makes code fast and clean:
  - `ArrayList`: fast indexed list for rules, logs, and query results.
  - `LinkedList` / `ArrayDeque` (`Deque`): fast queue/FIFO window (`SlidingWindow`, `RequestBuffer`).
  - `HashSet` / `Set`: fast unique membership (`VALID_CATEGORIES`).
  - `LinkedHashMap` / `HashMap` / `TreeMap`: key-value lookup preserving insertion order or sorted keys (`GenericStore`, `compiledPatterns`, `CategoryCount` totals).
  - `Iterator` / `Comparator` / `Collections`: safe traversal, custom sorting (`Comparator.comparingInt(...).reversed()`), and `Collections.unmodifiableList(...)`.
- **Where in ThreatGate:** `GenericStore.java`, `SlidingWindow.java`, `RuleService.java`, `AttackLogService.java`, `DashboardService.java`.
- **Syntax:**
```java
List<AttackLog> sorted = logs.stream()
        .sorted(Comparator.comparingInt(AttackLog::getRiskScore).reversed())
        .collect(Collectors.toList());
```

---

## 7. Multithreading, Thread Lifecycle, Synchronization & `wait()` / `notifyAll()`

- **Simple words:**
  - **Program vs Process vs Thread:** A running JVM is a *process*; *threads* are lightweight workers inside it sharing memory.
  - **`Thread` & `Runnable`:** Define work in `run()`, launch a new thread with `start()`, pause with `sleep()`, wait for completion with `join()`, and stop cleanly with `interrupt()`.
  - **6 Thread States:** `NEW`, `RUNNABLE`, `BLOCKED`, `WAITING`, `TIMED_WAITING`, `TERMINATED` — all 6 are traced in `TrafficPipelineService.captureThreadLifecycleReport()`.
  - **Daemon thread:** Background helper (`ExpirySweeperWorker.setDaemon(true)`) that never blocks JVM shutdown.
  - **Intrinsic lock (`synchronized`) & `volatile`:** Prevents **race conditions** so two threads don't corrupt shared counters (`SlidingWindow`, `GenericStore`).
  - **`wait()` / `notifyAll()`:** Producer threads sleep when `RequestBuffer` is full (`while (isFull()) wait();`) and wake consumers (`notifyAll()`) when an item is added.
- **Where in ThreatGate:** `RequestBuffer.java`, `TrafficProducerWorker.java`, `TrafficConsumerWorker.java`, `ExpirySweeperWorker.java`, `SlidingWindow.java`, `TrafficPipelineService.java`.
- **Syntax:**
```java
public synchronized void produce(T item) throws InterruptedException {
    while (queue.size() >= capacity) {
        wait();
    }
    queue.addLast(item);
    notifyAll();
}
```

---

## 8. JDBC & MySQL Database Programming

- **Simple words:** JDBC connects Java to **MySQL 8.0**:
  1. Load driver: `Class.forName("com.mysql.cj.jdbc.Driver")`.
  2. Open `Connection` via `DriverManager.getConnection(url, user, password)`.
  3. Run `PreparedStatement` with `?` placeholders (`executeQuery()` for `SELECT`, `executeUpdate()` for `INSERT`/`UPDATE`/`DELETE`) to prevent SQL injection.
  4. Map each `ResultSet` row to a Java model using typed getters (`rs.getInt("id")`, `rs.getString("email")`).
- **Where in ThreatGate:** `DatabaseConnection.java`, `SchemaInitializer.java`, `JdbcTemplateHelper.java`, `OrgJdbcDao.java`, `UserJdbcDao.java`, `RuleJdbcDao.java`, `AttackLogJdbcDao.java`, `BlockedIpJdbcDao.java`.
- **Syntax:**
```java
String sql = "SELECT id, email, role FROM users WHERE email = ?";
try (Connection conn = db.getConnection();
     PreparedStatement ps = conn.prepareStatement(sql)) {
    ps.setString(1, email);
    try (ResultSet rs = ps.executeQuery()) {
        if (rs.next()) {
            return Optional.of(mapRow(rs));
        }
    }
}
```

---

## 9. Lambda Expressions, Functional Interfaces & Stream API

- **Simple words:** A **functional interface** has one abstract method (`@FunctionalInterface`). A **lambda** (`x -> x.isBlocked()`) or **method reference** (`AttackLog::isBlocked`) implements it concisely. **Streams** process collections lazily through pipelines: `filter()`, `map()`, `sorted()`, `distinct()`, `limit()`, `skip()`, `collect()`.
- **Where in ThreatGate:** `RowMapper.java`, `StatementBinder.java`, `RequestValidator.java`, `RuleMatcher.java`, `AttackLogService.java`, `DashboardService.java`.
- **Syntax:**
```java
List<String> blockedIps = logs.stream()
        .filter(AttackLog::isBlocked)
        .map(AttackLog::getIpAddress)
        .distinct()
        .sorted()
        .collect(Collectors.toList());
```

---

## 10. Generics & Bounded Wildcards

- **Simple words:** Generics (`<T, ID>`) give compile-time type safety without casts. The diamond operator (`<>`) infers types. `? extends X` reads safely (producer); `? super X` writes safely (consumer).
- **Where in ThreatGate:** `Identifiable<ID>`, `DataRepository<T extends Identifiable<ID>, ID>`, `GenericStore<T, ID>`, `RequestBuffer<T>`.
- **Syntax:**
```java
public class GenericStore<T extends Identifiable<ID>, ID> {
    public <R> List<R> filterAndMap(Predicate<? super T> filter, Function<? super T, R> mapper) {
        return findAll().stream().filter(filter).map(mapper).collect(Collectors.toList());
    }
}
```

---

## 11. File Handling (`FileInputStream`/`OutputStream`, `FileReader`/`Writer`, `StreamTokenizer`, CSV)

- **Simple words:**
  - **Byte streams (`FileInputStream` / `FileOutputStream`):** Read/write raw bytes (`audit_snapshot.bin`, byte-by-byte file backup).
  - **Character streams (`FileReader` / `FileWriter` + `BufferedReader` / `BufferedWriter`):** Read/write UTF-8 text and CSV files line by line.
  - **`StreamTokenizer`:** Splits a text rule file (`sample_rules_tokens.txt`) into words, numbers, and quoted strings (`RULE sqli 75 "pattern" "description"`).
- **Where in ThreatGate:** `FilePersistenceService.java`, `CsvCodec.java`, and verified live in `ThreatGateTestRunner.java` (`Test 8.1–8.4`), while `WebApiServer.java` also uses `java.security.MessageDigest` (`SHA-256`) for stateless Bearer token signing.
- **Syntax:**
```java
try (FileInputStream in = new FileInputStream(src);
     FileOutputStream out = new FileOutputStream(dst)) {
    int b;
    while ((b = in.read()) != -1) {
        out.write(b);
    }
}
```
