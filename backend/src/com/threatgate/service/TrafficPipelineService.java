package com.threatgate.service;

import com.threatgate.db.ThreatGateDao.AttackLogDao;
import com.threatgate.exception.ThreatGateException.DatabaseException;
import com.threatgate.model.Models.AttackLog;
import com.threatgate.model.Models.BlockedIp;
import com.threatgate.model.Models.CategoryCount;
import com.threatgate.model.Models.DashboardStats;
import com.threatgate.model.Models.DetectionRule;
import com.threatgate.model.Models.InspectionRequest;
import com.threatgate.model.Models.InspectionResult;
import com.threatgate.model.Models.TimelineBucket;
import java.sql.Timestamp;
import java.time.Instant;
import java.time.ZoneId;
import java.time.format.DateTimeFormatter;
import java.util.ArrayList;
import java.util.Collections;
import java.util.Comparator;
import java.util.LinkedHashMap;
import java.util.LinkedList;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;
import java.util.stream.Collectors;

/**
 * Consolidated inspection pipeline, producer-consumer concurrency buffer/workers,
 * daemon expiry sweeper, Stream API log queries, and dashboard analytics aggregation.
 */
public class TrafficPipelineService {
    public static final int DEFAULT_TRY_MODE_REQUESTS = 500;

    private final DetectionEngine detectionEngine;
    private final RuleService ruleService;
    private final BruteForceService bruteForceService;
    private final AttackLogService attackLogService;

    private ExpirySweeperWorker expirySweeperWorker;

    public TrafficPipelineService(
            DetectionEngine detectionEngine,
            RuleService ruleService,
            BruteForceService bruteForceService,
            AttackLogService attackLogService) {
        this.detectionEngine = detectionEngine;
        this.ruleService = ruleService;
        this.bruteForceService = bruteForceService;
        this.attackLogService = attackLogService;
    }

    public WafDecision processSingleRequest(InspectionRequest request) {
        int orgId = request.getOrgId();
        String ip = request.getIpAddress();
        String method = request.getMethod();
        String url = request.getUrl();
        String reqBody = request.getBody();
        String userAgent = request.getUserAgent();

        try {
            Optional<BlockedIp> activeBlock = bruteForceService.findActiveBlock(orgId, ip);
            if (activeBlock.isPresent()) {
                AttackLog log = buildLog(orgId, ip, method, url, "brute_force", 100, "blocked", null, userAgent, reqBody);
                attackLogService.recordLog(log);
                String reason = activeBlock.get().getReason();
                return new WafDecision(log, 100, "brute_force", true, 403,
                        "IP blocked: " + (reason != null ? reason : "policy"));
            }

            Optional<BlockedIp> rateLimitBlock = bruteForceService.trackRequest(orgId, ip);
            if (rateLimitBlock.isPresent()) {
                AttackLog log = buildLog(orgId, ip, method, url, "brute_force", 95, "blocked", null, userAgent, reqBody);
                attackLogService.recordLog(log);
                return new WafDecision(log, 95, "brute_force", true, 429, rateLimitBlock.get().getReason());
            }

            List<DetectionRule> activeRules = ruleService.getActiveRules(orgId);
            Map<Integer, Pattern> compiled = ruleService.getCompiledPatternsSnapshot();
            InspectionResult result = detectionEngine.inspect(request, activeRules, compiled);

            if (result.isBlocked()) {
                AttackLog log = buildLog(
                        orgId, ip, method, url,
                        toAttackLogCategory(result.getCategory()),
                        result.getRiskScore(), "blocked", result.getMatchedRuleId(), userAgent, reqBody
                );
                attackLogService.recordLog(log);

                Optional<BlockedIp> strikeBlock = bruteForceService.trackAttack(orgId, ip);
                if (strikeBlock.isPresent()) {
                    AttackLog strikeLog = buildLog(
                            orgId, ip, method, url, "brute_force", 95, "blocked", null, userAgent, reqBody
                    );
                    attackLogService.recordLog(strikeLog);
                }

                return new WafDecision(
                        log, result.getRiskScore(), result.getCategory(), true, 403,
                        "Blocked as " + result.getCategory() + " (risk=" + result.getRiskScore() + ")"
                );
            }

            AttackLog allowedLog = buildLog(
                    orgId, ip, method, url,
                    toAttackLogCategory(result.getCategory()),
                    result.getRiskScore(), "allowed", result.getMatchedRuleId(), userAgent, reqBody
            );
            attackLogService.recordLog(allowedLog);

            int status = request.getSimulatedLoginStatus();
            String allowReason = "Allowed";
            if (bruteForceService.isLoginPath(url)) {
                if (status == 401 || status == 403) {
                    Optional<BlockedIp> loginBlock = bruteForceService.trackFailedLogin(orgId, ip);
                    if (loginBlock.isPresent()) {
                        AttackLog bfLog = buildLog(orgId, ip, method, url, "brute_force", 90, "blocked", null, userAgent, reqBody);
                        attackLogService.recordLog(bfLog);
                    } else {
                        allowReason = "Allowed (failed login recorded; auto-blocks at "
                                + bruteForceService.getLoginFailMax() + " fails)";
                    }
                } else if (status > 0 && status < 400 && "POST".equalsIgnoreCase(method)) {
                    bruteForceService.clearFailedLogins(orgId, ip);
                }
            }

            return new WafDecision(allowedLog, result.getRiskScore(), result.getCategory(), false, 200, allowReason);
        } catch (DatabaseException e) {
            AttackLog fallbackLog = buildLog(orgId, ip, method, url, "none", 100, "blocked", null, userAgent, reqBody);
            return new WafDecision(fallbackLog, 100, "none", true, 503,
                    "Inspection unavailable - blocked by default: " + e.getMessage());
        }
    }

    private String toAttackLogCategory(String category) {
        if (category == null) {
            return "none";
        }
        return switch (category.toLowerCase()) {
            case "sqli", "xss", "path_traversal", "brute_force", "none" -> category.toLowerCase();
            default -> "none";
        };
    }

    private AttackLog buildLog(
            int orgId,
            String ip,
            String method,
            String path,
            String category,
            int riskScore,
            String action,
            Integer matchedRuleId,
            String userAgent,
            String requestBody) {
        return new AttackLog(
                0L, orgId, ip, method, path, category, riskScore, action, matchedRuleId, userAgent, requestBody,
                new Timestamp(System.currentTimeMillis())
        );
    }

    public synchronized void startExpirySweeper(long intervalMs) {
        if (expirySweeperWorker != null && expirySweeperWorker.isAlive()) {
            return;
        }
        expirySweeperWorker = new ExpirySweeperWorker("threatgate-expiry-sweeper", bruteForceService, intervalMs);
        expirySweeperWorker.start();
    }

    public synchronized void stopExpirySweeper() {
        if (expirySweeperWorker != null) {
            expirySweeperWorker.stopWorker();
            try {
                expirySweeperWorker.join(1000L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
            expirySweeperWorker = null;
        }
    }

    public TryModeReport runTryModeDemo(int orgId, int totalRequests) throws InterruptedException {
        int safeTotal = Math.max(40, Math.min(totalRequests, 2000));
        List<InspectionRequest> requests = buildTryModeRequests(orgId, safeTotal);

        long startNanos = System.nanoTime();
        List<WafDecision> decisions = runConcurrentBatch(requests, 4, 0L, true, "try-mode");
        long elapsedMs = Math.max(1L, (System.nanoTime() - startNanos) / 1_000_000L);

        long blockedCount = decisions.stream().filter(WafDecision::isBlocked).count();
        long allowedCount = decisions.size() - blockedCount;
        Map<String, Long> categoryCounts = decisions.stream()
                .collect(Collectors.groupingBy(WafDecision::getCategory, LinkedHashMap::new, Collectors.counting()));
        List<DetectionRule> activeRules = ruleService.getActiveRules(orgId);
        Map<Integer, Pattern> compiled = ruleService.getCompiledPatternsSnapshot();
        List<WafDecision> samples = decisions.stream()
                .filter(d -> isStatelessDecisionReproducible(d.getLog(), activeRules, compiled))
                .limit(15)
                .collect(Collectors.toList());

        return new TryModeReport(
                requests.size(),
                decisions.size(),
                allowedCount,
                blockedCount,
                elapsedMs,
                categoryCounts,
                samples
        );
    }

    public boolean isStatelessDecisionReproducible(AttackLog log) {
        if (log == null) {
            return false;
        }
        return isStatelessDecisionReproducible(
                log,
                ruleService.getActiveRules(log.getOrgId()),
                ruleService.getCompiledPatternsSnapshot()
        );
    }

    private boolean isStatelessDecisionReproducible(
            AttackLog log,
            List<DetectionRule> activeRules,
            Map<Integer, Pattern> compiled) {
        if (log == null || "brute_force".equalsIgnoreCase(log.getCategory())) {
            return false;
        }
        InspectionRequest replay = new InspectionRequest(
                log.getOrgId(),
                "127.0.0.1",
                log.getMethod(),
                log.getPath(),
                log.getRequestBody(),
                log.getUserAgent()
        );
        InspectionResult recheck = detectionEngine.inspect(replay, activeRules, compiled);
        return recheck.isBlocked() == log.isBlocked();
    }

    private List<WafDecision> runConcurrentBatch(
            List<InspectionRequest> requests,
            int workerCount,
            long producerDelayMs,
            boolean recordDecisions,
            String prefix) throws InterruptedException {
        RequestBuffer<InspectionRequest> batchBuffer = new RequestBuffer<>(64);
        List<TrafficConsumerWorker> consumers = new ArrayList<>();
        for (int w = 0; w < workerCount; w++) {
            consumers.add(new TrafficConsumerWorker(
                    prefix + "-consumer-" + (w + 1),
                    batchBuffer,
                    this,
                    Thread.MAX_PRIORITY,
                    recordDecisions
            ));
        }
        TrafficProducerWorker producerWorker = new TrafficProducerWorker(batchBuffer, requests, producerDelayMs);
        Thread producerThread = new Thread(producerWorker, prefix + "-producer");

        for (TrafficConsumerWorker consumer : consumers) {
            consumer.start();
        }
        producerThread.start();

        producerThread.join();
        batchBuffer.close();

        List<WafDecision> combined = new ArrayList<>();
        for (TrafficConsumerWorker consumer : consumers) {
            consumer.join();
            if (recordDecisions) {
                combined.addAll(consumer.getDecisions());
            }
        }
        return combined;
    }

    private List<InspectionRequest> buildTryModeRequests(int orgId, int totalRequests) {
        String[] benignPaths = {
                "/", "/api/products?id=101", "/search?q=hello", "/search?q=O'Brien",
                "/search?q=select+the+best+items+from+our+store", "/pricing",
                "/docs/getting-started", "/api/orders?page=2", "/catalog?category=security", "/health"
        };
        String[] sqliPaths = {
                "/api/users?id=1' OR '1'='1", "/api/products?id=1 OR 1=1",
                "/api/users?id=1 UNION/**/SELECT password FROM users",
                "/search?q='; DROP TABLE users;--", "/api/items?id=1 AND SLEEP(5)",
                "/api/schema?q=information_schema.tables",
                "/api/profile?id=extractvalue(1,concat(0x7e,version()))", "/login?user=admin'--"
        };
        String[] xssPaths = {
                "/search?q=<script>alert(1)</script>", "/comments?text=&#60;script&#62;alert(1)",
                "/profile?bio=<img src=x onerror=alert(1)>", "/redirect?next=javascript:alert(1)",
                "/embed?src=<iframe src=https://evil.example>",
                "/preview?html=data:text/html,<script>alert(1)</script>",
                "/search?q=select+title+from+posts&cb=alert(1)"
        };
        String[] traversalPaths = {
                "/files?name=../../../../etc/passwd",
                "/files?name=%252e%252e%252f%252e%252e%252fetc/passwd",
                "/download?path=/.env", "/static?file=/.git/config",
                "/view?doc=file:///etc/passwd", "/upload?img=avatar.php%00.jpg",
                "/assets?f=..\\..\\windows\\win.ini"
        };

        List<InspectionRequest> list = new ArrayList<>(totalRequests);
        int loginWave1Count = 0;
        int loginWave2Count = 0;
        int strikeWave1Count = 0;
        int strikeWave2Count = 0;
        int maxLoginEach = bruteForceService.getLoginFailMax() + 2;
        int maxStrikeEach = bruteForceService.getAttackStrikeMax() + 2;

        for (int i = 0; i < totalRequests; i++) {
            int bucket = i % 20;
            if (i >= 40 && i < 120 && loginWave1Count < maxLoginEach && bucket == 18) {
                loginWave1Count++;
                list.add(new InspectionRequest(
                        orgId, "198.51.100.77", "POST", "/login",
                        "email=admin@threatgate.dev", "hydra-cli/9.5", "", "", 401
                ));
                continue;
            }
            if (i >= 60 && i < 160 && loginWave2Count < maxLoginEach && bucket == 19) {
                loginWave2Count++;
                list.add(new InspectionRequest(
                        orgId, "198.51.100.88", "POST", "/signin",
                        "email=viewer@threatgate.dev", "burp-intruder/2.0", "", "", 401
                ));
                continue;
            }
            if (i >= 80 && i < 240 && strikeWave1Count < maxStrikeEach && bucket == 17) {
                strikeWave1Count++;
                list.add(new InspectionRequest(
                        orgId, "192.0.2.88", "GET",
                        "/api/items?id=1 UNION/**/SELECT username FROM users", "", "sqlmap/1.8"
                ));
                continue;
            }
            if (i >= 100 && i < 280 && strikeWave2Count < maxStrikeEach && bucket == 15) {
                strikeWave2Count++;
                list.add(new InspectionRequest(
                        orgId, "192.0.2.99", "POST",
                        "/comments", "body=<script>document.cookie</script>", "xsser/1.0"
                ));
                continue;
            }
            if (i >= totalRequests - 12) {
                String blockedOffender = switch (i % 4) {
                    case 0 -> "198.51.100.77";
                    case 1 -> "198.51.100.88";
                    case 2 -> "192.0.2.88";
                    default -> "192.0.2.99";
                };
                list.add(new InspectionRequest(
                        orgId, blockedOffender, "GET", "/api/dashboard", "", "scanner-probe/1.2"
                ));
                continue;
            }

            if (bucket < 10) {
                String ip = "203.0.113." + (10 + (i % 20));
                if (i % 25 == 0) {
                    list.add(new InspectionRequest(
                            orgId, ip, "POST", "/login", "email=viewer@threatgate.dev", "Mozilla/5.0", "", "", 200
                    ));
                } else {
                    list.add(new InspectionRequest(orgId, ip, "GET", benignPaths[i % benignPaths.length], "", "Mozilla/5.0"));
                }
            } else if (bucket < 14) {
                String ip = "198.51.100." + (10 + (i % 16));
                list.add(new InspectionRequest(orgId, ip, "GET", sqliPaths[i % sqliPaths.length], "", "curl/8.4"));
            } else if (bucket < 17) {
                String ip = "192.0.2." + (10 + (i % 16));
                if (i % 15 == 1) {
                    list.add(new InspectionRequest(orgId, ip, "GET", "/home", "", "<script>alert(1)</script>"));
                } else {
                    list.add(new InspectionRequest(
                            orgId, ip, "POST", xssPaths[i % xssPaths.length], "note=demo", "Mozilla/5.0"));
                }
            } else {
                String ip = "203.0.113." + (100 + (i % 16));
                list.add(new InspectionRequest(
                        orgId, ip, "GET", traversalPaths[i % traversalPaths.length], "", "python-requests/2.31"));
            }
        }
        while (loginWave1Count < maxLoginEach && list.size() > 5) {
            loginWave1Count++;
            list.set(list.size() - 5 - loginWave1Count, new InspectionRequest(
                    orgId, "198.51.100.77", "POST", "/login", "email=admin@threatgate.dev", "hydra-cli/9.5", "", "", 401
            ));
        }
        return list;
    }

    public List<String> captureThreadLifecycleReport() throws InterruptedException {
        List<String> lines = new ArrayList<>();
        lines.add("=== Active Pipeline Threads ===");
        if (expirySweeperWorker != null) {
            lines.add(formatThreadLine(expirySweeperWorker)
                    + String.format(" [sweeps=%d, purged=%d]",
                    expirySweeperWorker.getSweepCount(), expirySweeperWorker.getTotalPurged()));
        } else {
            lines.add("threatgate-expiry-sweeper: NOT STARTED");
        }

        lines.add("");
        lines.add("=== Thread Lifecycle State Trace (All 6 States) ===");

        final class SignalHolder {
            volatile boolean entered;
            volatile boolean stop;
        }
        final SignalHolder runnableSignal = new SignalHolder();
        Thread runnableProbe = new Thread(() -> {
            runnableSignal.entered = true;
            double acc = 1.0;
            while (!runnableSignal.stop) {
                acc = Math.sin(acc + 1.0);
            }
        }, "probe-runnable");
        lines.add("1. Before start()       -> " + runnableProbe.getName() + " state=" + runnableProbe.getState());

        runnableProbe.start();
        long waitLimit = System.currentTimeMillis() + 300L;
        while (!runnableSignal.entered && System.currentTimeMillis() < waitLimit) {
            Thread.sleep(2L);
        }
        lines.add("2. Inside active loop   -> " + runnableProbe.getName() + " state=" + runnableProbe.getState());
        runnableSignal.stop = true;
        runnableProbe.join();
        lines.add("6. After join()         -> " + runnableProbe.getName() + " state=" + runnableProbe.getState());

        final Object blockMonitor = new Object();
        Thread blockedProbe = new Thread(() -> {
            synchronized (blockMonitor) {
                runnableSignal.entered = false;
            }
        }, "probe-blocked");
        Thread.State observedBlocked = Thread.State.RUNNABLE;
        synchronized (blockMonitor) {
            blockedProbe.start();
            long deadline = System.currentTimeMillis() + 300L;
            while (System.currentTimeMillis() < deadline) {
                observedBlocked = blockedProbe.getState();
                if (observedBlocked == Thread.State.BLOCKED) {
                    break;
                }
                Thread.sleep(2L);
            }
        }
        blockedProbe.join();
        lines.add("3. Contending on lock   -> " + blockedProbe.getName() + " state=" + observedBlocked);

        final Object waitMonitor = new Object();
        final boolean[] releaseWait = { false };
        Thread waitingProbe = new Thread(() -> {
            synchronized (waitMonitor) {
                while (!releaseWait[0]) {
                    try {
                        waitMonitor.wait();
                    } catch (InterruptedException e) {
                        Thread.currentThread().interrupt();
                        return;
                    }
                }
            }
        }, "probe-waiting");
        waitingProbe.start();
        Thread.State observedWaiting = Thread.State.RUNNABLE;
        long waitDeadline = System.currentTimeMillis() + 300L;
        while (System.currentTimeMillis() < waitDeadline) {
            observedWaiting = waitingProbe.getState();
            if (observedWaiting == Thread.State.WAITING) {
                break;
            }
            Thread.sleep(2L);
        }
        synchronized (waitMonitor) {
            releaseWait[0] = true;
            waitMonitor.notifyAll();
        }
        waitingProbe.join();
        lines.add("4. Guarded wait() block -> " + waitingProbe.getName() + " state=" + observedWaiting);

        Thread timedWaitingProbe = new Thread(() -> {
            try {
                Thread.sleep(200L);
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            }
        }, "probe-timed-waiting");
        timedWaitingProbe.start();
        Thread.State observedTimed = Thread.State.RUNNABLE;
        long timedDeadline = System.currentTimeMillis() + 300L;
        while (System.currentTimeMillis() < timedDeadline) {
            observedTimed = timedWaitingProbe.getState();
            if (observedTimed == Thread.State.TIMED_WAITING) {
                break;
            }
            Thread.sleep(2L);
        }
        timedWaitingProbe.interrupt();
        timedWaitingProbe.join();
        lines.add("5. Inside sleep(ms)     -> " + timedWaitingProbe.getName() + " state=" + observedTimed);

        return lines;
    }

    private String formatThreadLine(Thread thread) {
        return String.format("%s | state=%s | priority=%d | daemon=%s | alive=%s",
                thread.getName(), thread.getState(), thread.getPriority(), thread.isDaemon(), thread.isAlive());
    }

    public static final class AttackLogService {
        private final AttackLogDao attackLogDao;
        private long totalRecordedCounter = 0L;

        public AttackLogService(AttackLogDao attackLogDao) {
            this.attackLogDao = attackLogDao;
        }

        public synchronized AttackLog recordLog(AttackLog log) throws DatabaseException {
            AttackLog saved = attackLogDao.insert(log);
            totalRecordedCounter++;
            return saved;
        }

        public List<AttackLog> listRecentLogs(int orgId, int limit) throws DatabaseException {
            int safeLimit = Math.max(1, Math.min(limit, 500));
            return attackLogDao.findRecentByOrg(orgId, safeLimit);
        }

        public List<AttackLog> listAllLogs(int orgId) throws DatabaseException {
            return attackLogDao.findAllByOrg(orgId);
        }

        public List<AttackLog> getPagedLogs(
                int orgId,
                int page,
                int pageSize,
                String categoryFilter,
                String actionFilter) throws DatabaseException {
            int safePage = Math.max(1, page);
            int safeSize = Math.max(1, Math.min(pageSize, 100));
            long offset = (long) (safePage - 1) * safeSize;
            String cat = categoryFilter != null ? categoryFilter.trim().toLowerCase() : "";
            String act = actionFilter != null ? actionFilter.trim().toLowerCase() : "";

            return listAllLogs(orgId).stream()
                    .filter(log -> cat.isEmpty() || "all".equals(cat) || log.getCategory().equalsIgnoreCase(cat))
                    .filter(log -> act.isEmpty() || "all".equals(act) || log.getAction().equalsIgnoreCase(act))
                    .skip(offset)
                    .limit(safeSize)
                    .collect(Collectors.toList());
        }

        public List<String> getDistinctBlockedIps(int orgId) throws DatabaseException {
            return listAllLogs(orgId).stream()
                    .filter(AttackLog::isBlocked)
                    .map(AttackLog::getIpAddress)
                    .distinct()
                    .sorted()
                    .collect(Collectors.toList());
        }

        public List<AttackLog> getTopHighRiskLogs(int orgId, int limit) throws DatabaseException {
            int safeLimit = Math.max(1, Math.min(limit, 100));
            return listAllLogs(orgId).stream()
                    .filter(log -> log.getRiskScore() > 0)
                    .sorted(Comparator.comparingInt(AttackLog::getRiskScore).reversed()
                            .thenComparing(Comparator.comparingLong(AttackLog::getId).reversed()))
                    .limit(safeLimit)
                    .collect(Collectors.toList());
        }

        public synchronized long getTotalRecordedCounter() {
            return totalRecordedCounter;
        }
    }

    public static final class DashboardService {
        private static final long ONE_DAY_MS = 24L * 3600L * 1000L;
        private static final long ONE_HOUR_MS = 3600L * 1000L;
        private static final DateTimeFormatter BUCKET_FORMATTER =
                DateTimeFormatter.ofPattern("HH:mm").withZone(ZoneId.systemDefault());

        private final AttackLogService attackLogService;
        private final BruteForceService bruteForceService;

        public DashboardService(AttackLogService attackLogService, BruteForceService bruteForceService) {
            this.attackLogService = attackLogService;
            this.bruteForceService = bruteForceService;
        }

        public DashboardStats getStats(int orgId) throws DatabaseException {
            List<AttackLog> orgLogs = attackLogService.listAllLogs(orgId);
            long activeBlockedIps = bruteForceService.countActiveBlockedIps(orgId);

            long totalRequests = orgLogs.size();
            long totalBlocked = orgLogs.stream().filter(AttackLog::isBlocked).count();
            long totalAllowed = totalRequests - totalBlocked;

            long now = System.currentTimeMillis();
            long dayAgo = now - ONE_DAY_MS;
            long hourAgo = now - ONE_HOUR_MS;

            Map<String, Long> categoryMap = orgLogs.stream()
                    .filter(log -> log.getCreatedAt() != null && log.getCreatedAt().getTime() >= dayAgo)
                    .collect(Collectors.groupingBy(AttackLog::getCategory, Collectors.counting()));

            List<CategoryCount> byCategory = categoryMap.entrySet().stream()
                    .map(entry -> new CategoryCount(entry.getKey(), entry.getValue()))
                    .sorted(Comparator.comparingLong(CategoryCount::getCount).reversed()
                            .thenComparing(CategoryCount::getCategory))
                    .collect(Collectors.toList());

            Map<String, List<AttackLog>> bucketGroups = orgLogs.stream()
                    .filter(log -> log.getCreatedAt() != null && log.getCreatedAt().getTime() >= hourAgo)
                    .collect(Collectors.groupingBy(
                            log -> BUCKET_FORMATTER.format(Instant.ofEpochMilli(log.getCreatedAt().getTime()))
                    ));

            List<TimelineBucket> timeline = bucketGroups.entrySet().stream()
                    .map(entry -> {
                        long allowedCount = entry.getValue().stream().filter(log -> !log.isBlocked()).count();
                        long blockedCount = entry.getValue().size() - allowedCount;
                        return new TimelineBucket(entry.getKey(), allowedCount, blockedCount);
                    })
                    .sorted(Comparator.comparing(TimelineBucket::getBucket))
                    .collect(Collectors.toList());

            return new DashboardStats(totalRequests, totalBlocked, totalAllowed, activeBlockedIps, byCategory, timeline);
        }
    }

    public static final class RequestBuffer<T> {
        private final LinkedList<T> queue = new LinkedList<>();
        private final int capacity;
        private boolean closed;

        public RequestBuffer(int capacity) {
            this.capacity = Math.max(1, capacity);
            this.closed = false;
        }

        public synchronized void produce(T item) throws InterruptedException {
            while (queue.size() >= capacity && !closed) {
                wait();
            }
            if (closed) {
                return;
            }
            queue.addLast(item);
            notifyAll();
        }

        public synchronized T consume() throws InterruptedException {
            while (queue.isEmpty() && !closed) {
                wait();
            }
            if (queue.isEmpty()) {
                return null;
            }
            T item = queue.removeFirst();
            notifyAll();
            return item;
        }

        public synchronized void close() {
            this.closed = true;
            notifyAll();
        }

        public synchronized void reopen() {
            this.closed = false;
            notifyAll();
        }

        public synchronized int size() {
            return queue.size();
        }

        public synchronized boolean isClosed() {
            return closed;
        }

        public int getCapacity() {
            return capacity;
        }
    }

    public static final class TrafficProducerWorker implements Runnable {
        private final RequestBuffer<InspectionRequest> buffer;
        private final long delayMs;
        private final List<InspectionRequest> fixedBatch;
        private volatile boolean running = true;
        private int producedCount = 0;

        public TrafficProducerWorker(
                RequestBuffer<InspectionRequest> buffer,
                List<InspectionRequest> fixedBatch,
                long delayMs) {
            this.buffer = buffer;
            this.delayMs = Math.max(0L, delayMs);
            this.fixedBatch = new ArrayList<>(fixedBatch);
        }

        @Override
        public void run() {
            try {
                for (InspectionRequest request : fixedBatch) {
                    if (!running || Thread.currentThread().isInterrupted()) {
                        break;
                    }
                    buffer.produce(request);
                    incrementProduced();
                    if (delayMs > 0) {
                        Thread.sleep(delayMs);
                    }
                }
            } catch (InterruptedException e) {
                Thread.currentThread().interrupt();
            } finally {
                running = false;
            }
        }

        public void stopWorker() {
            this.running = false;
        }

        public synchronized int getProducedCount() {
            return producedCount;
        }

        private synchronized void incrementProduced() {
            producedCount++;
        }
    }

    public static final class TrafficConsumerWorker extends Thread {
        private final RequestBuffer<InspectionRequest> buffer;
        private final TrafficPipelineService pipelineService;
        private final List<WafDecision> decisions = new ArrayList<>();
        private final boolean recordDecisions;
        private volatile boolean running = true;
        private int consumedCount = 0;

        public TrafficConsumerWorker(
                String name,
                RequestBuffer<InspectionRequest> buffer,
                TrafficPipelineService pipelineService,
                int priority,
                boolean recordDecisions) {
            super(name);
            this.buffer = buffer;
            this.pipelineService = pipelineService;
            this.recordDecisions = recordDecisions;
            setPriority(Math.max(Thread.MIN_PRIORITY, Math.min(Thread.MAX_PRIORITY, priority)));
        }

        @Override
        public void run() {
            try {
                while (running && !isInterrupted()) {
                    InspectionRequest request = buffer.consume();
                    if (request == null) {
                        break;
                    }
                    WafDecision decision = pipelineService.processSingleRequest(request);
                    recordProcessed(decision);
                }
            } catch (InterruptedException e) {
                interrupt();
            } finally {
                running = false;
            }
        }

        private synchronized void recordProcessed(WafDecision decision) {
            consumedCount++;
            if (recordDecisions && decision != null) {
                decisions.add(decision);
            }
        }

        public void stopWorker() {
            this.running = false;
            interrupt();
        }

        public synchronized int getConsumedCount() {
            return consumedCount;
        }

        public synchronized List<WafDecision> getDecisions() {
            return Collections.unmodifiableList(new ArrayList<>(decisions));
        }
    }

    public static final class ExpirySweeperWorker extends Thread {
        private final BruteForceService bruteForceService;
        private final long intervalMs;
        private volatile boolean running = true;
        private int sweepCount = 0;
        private int totalPurged = 0;

        public ExpirySweeperWorker(String name, BruteForceService bruteForceService, long intervalMs) {
            super(name);
            this.bruteForceService = bruteForceService;
            this.intervalMs = Math.max(50L, intervalMs);
            setDaemon(true);
            setPriority(Thread.MIN_PRIORITY);
        }

        @Override
        public void run() {
            try {
                while (running && !isInterrupted()) {
                    Thread.sleep(intervalMs);
                    if (!running || isInterrupted()) {
                        break;
                    }
                    try {
                        int purged = bruteForceService.purgeExpired();
                        recordSweep(purged);
                    } catch (DatabaseException ignored) {
                    }
                }
            } catch (InterruptedException e) {
                interrupt();
            } finally {
                running = false;
            }
        }

        private synchronized void recordSweep(int purged) {
            sweepCount++;
            totalPurged += purged;
        }

        public void stopWorker() {
            this.running = false;
            interrupt();
        }

        public synchronized int getSweepCount() {
            return sweepCount;
        }

        public synchronized int getTotalPurged() {
            return totalPurged;
        }
    }

    public static final class WafDecision {
        private final AttackLog log;
        private final int riskScore;
        private final String category;
        private final boolean blocked;
        private final int httpStatus;
        private final String reason;

        public WafDecision(
                AttackLog log,
                int riskScore,
                String category,
                boolean blocked,
                int httpStatus,
                String reason) {
            this.log = log;
            this.riskScore = riskScore;
            this.category = category;
            this.blocked = blocked;
            this.httpStatus = httpStatus;
            this.reason = reason;
        }

        public AttackLog getLog() {
            return log;
        }

        public int getRiskScore() {
            return riskScore;
        }

        public String getCategory() {
            return category;
        }

        public boolean isBlocked() {
            return blocked;
        }

        public int getHttpStatus() {
            return httpStatus;
        }

        public String getReason() {
            return reason;
        }
    }

    public static final class TryModeReport {
        private final int submittedCount;
        private final int processedCount;
        private final long allowedCount;
        private final long blockedCount;
        private final long elapsedMs;
        private final LinkedHashMap<String, Long> categoryBreakdown;
        private final ArrayList<WafDecision> sampleDecisions;

        public TryModeReport(
                int submittedCount,
                int processedCount,
                long allowedCount,
                long blockedCount,
                long elapsedMs,
                Map<String, Long> categoryBreakdown,
                List<WafDecision> sampleDecisions) {
            this.submittedCount = submittedCount;
            this.processedCount = processedCount;
            this.allowedCount = allowedCount;
            this.blockedCount = blockedCount;
            this.elapsedMs = elapsedMs;
            this.categoryBreakdown = categoryBreakdown != null
                    ? new LinkedHashMap<>(categoryBreakdown)
                    : new LinkedHashMap<>();
            this.sampleDecisions = sampleDecisions != null
                    ? new ArrayList<>(sampleDecisions)
                    : new ArrayList<>();
        }

        public int getSubmittedCount() {
            return submittedCount;
        }

        public int getProcessedCount() {
            return processedCount;
        }

        public long getAllowedCount() {
            return allowedCount;
        }

        public long getBlockedCount() {
            return blockedCount;
        }

        public long getElapsedMs() {
            return elapsedMs;
        }

        public Map<String, Long> getCategoryBreakdown() {
            return Collections.unmodifiableMap(categoryBreakdown);
        }

        public List<WafDecision> getSampleDecisions() {
            return Collections.unmodifiableList(sampleDecisions);
        }
    }
}
