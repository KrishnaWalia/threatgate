package com.threatgate.app;

import com.threatgate.db.DatabaseConfig;
import com.threatgate.exception.AuthenticationException;
import com.threatgate.exception.DatabaseException;
import com.threatgate.exception.EntityNotFoundException;
import com.threatgate.exception.InvalidDataException;
import com.threatgate.exception.UnauthorizedRoleException;
import com.threatgate.model.AttackLog;
import com.threatgate.model.BlockedIp;
import com.threatgate.model.CategoryCount;
import com.threatgate.model.DashboardStats;
import com.threatgate.model.DetectionRule;
import com.threatgate.model.InspectionRequest;
import com.threatgate.model.Organization;
import com.threatgate.model.TimelineBucket;
import com.threatgate.model.User;
import com.threatgate.service.AuthService;
import com.threatgate.service.FilePersistenceService;
import com.threatgate.service.ThreatGateFacade;
import com.threatgate.service.TrafficPipelineService;
import java.io.File;
import java.io.IOException;
import java.text.SimpleDateFormat;
import java.util.Date;
import java.util.List;
import java.util.Map;
import java.util.Scanner;

public final class Main {
    private static final String LINE_WIDE =
            "==========================================================================================================";
    private static final String LINE_THIN =
            "----------------------------------------------------------------------------------------------------------";

    private final Scanner scanner;
    private final ThreatGateFacade facade;
    private User currentUser;

    private Main(Scanner scanner, ThreatGateFacade facade) {
        this.scanner = scanner;
        this.facade = facade;
    }

    public static void main(String[] args) {
        String baseDir = resolveBackendBaseDir();
        String dataDir = baseDir + File.separator + "data";
        String configPath = baseDir + File.separator + "db.properties";
        String examplePath = baseDir + File.separator + "db.properties.example";

        Scanner inputScanner = new Scanner(System.in);
        ThreatGateFacade threatGateFacade = new ThreatGateFacade(dataDir, configPath, examplePath);
        Main cli = new Main(inputScanner, threatGateFacade);
        try {
            if (threatGateFacade.isDatabaseActive() || cli.promptDatabaseSetup()) {
                cli.run();
            } else {
                System.err.println("  [EXIT] MySQL is required. Start MySQL and edit backend/db.properties, then run again.");
            }
        } finally {
            threatGateFacade.shutdown();
            inputScanner.close();
        }
    }

    private boolean promptDatabaseSetup() {
        System.out.println(LINE_WIDE);
        System.out.println("  [DB ERROR] Could not connect to MySQL: " + facade.getDatabaseConnection().getLastError());
        System.out.println("  Enter your MySQL details (type q as host to quit). Settings are saved to db.properties.");
        System.out.println(LINE_WIDE);
        for (int attempt = 1; attempt <= 3; attempt++) {
            String host = readOptionalString("MySQL host [localhost]: ");
            if (host.equalsIgnoreCase("q")) {
                return false;
            }
            String portRaw = readOptionalString("MySQL port [3306]: ");
            int port = 3306;
            try {
                port = portRaw.isEmpty() ? 3306 : Integer.parseInt(portRaw);
            } catch (NumberFormatException e) {
                System.err.println("  [!] Invalid port, using 3306.");
            }
            String dbName = readOptionalString("Database name [threatgate]: ");
            String user = readOptionalString("MySQL user [root]: ");
            String password = readOptionalString("MySQL password: ");
            try {
                facade.reconnectDatabase(host, port, dbName, user, password, true);
                System.out.println("  [SUCCESS] Connected to MySQL and verified schema.");
                return true;
            } catch (DatabaseException e) {
                System.err.println("  [DB ERROR] " + e.getMessage());
            }
        }
        return false;
    }

    private static String resolveBackendBaseDir() {
        File nestedExample = new File("backend" + File.separator + "db.properties.example");
        File nestedSrc = new File("backend" + File.separator + "src");
        if (nestedExample.exists() || nestedSrc.exists()) {
            return "backend";
        }
        return ".";
    }

    private void run() {
        printLandingBanner();
        boolean appRunning = true;

        while (appRunning) {
            if (currentUser == null) {
                appRunning = runAuthGate();
            } else {
                appRunning = runConsoleLoop();
            }
        }
        printGoodbyeBanner();
    }

    private boolean runAuthGate() {
        System.out.println(LINE_WIDE);
        System.out.println("                                   THREATGATE CONSOLE - SIGN IN");
        System.out.println(LINE_WIDE);
        printStorageBanner();
        System.out.println("  Demo Credentials: admin@threatgate.dev / Admin123!  |  viewer@threatgate.dev / Viewer123!");
        System.out.println(LINE_THIN);
        System.out.println("  [1] Sign In");
        System.out.println("  [2] Try Mode - Launch with 500-Request Demo Dataset");
        System.out.println("  [3] Register New Viewer Account");
        System.out.println("  [4] Exit");
        System.out.println(LINE_WIDE);
        System.out.print("  Select an option [1-4]: ");

        int choice = readMenuChoice(1, 4, 4);
        System.out.println();
        switch (choice) {
            case 1 -> handleSignIn();
            case 2 -> handleQuickTryMode();
            case 3 -> handleRegister();
            case 4 -> {
                return false;
            }
            default -> System.out.println("  [!] Invalid option.");
        }
        return true;
    }

    private void handleQuickTryMode() {
        System.out.println(LINE_THIN);
        System.out.println("                      TRY MODE - 500-REQUEST PRESENTATION DEMO");
        System.out.println(LINE_THIN);
        try {
            currentUser = facade.getAuthService().login(
                    AuthService.DEFAULT_ADMIN_EMAIL,
                    AuthService.DEFAULT_ADMIN_PASSWORD
            );
            System.out.printf("  [TRY MODE] Signed in as %s [%s]%n",
                    currentUser.getEmail(), currentUser.getRole().toUpperCase());
            executeTryMode(TrafficPipelineService.DEFAULT_TRY_MODE_REQUESTS);
            System.out.println("  Tip: Open [1] Dashboard Overview, [2] Live Feed, [6] Blocked IPs, or [7] DB Explorer.");
        } catch (AuthenticationException | DatabaseException e) {
            System.err.println("  [AUTH ERROR] Could not start Try Mode: " + e.getMessage());
            currentUser = null;
        }
    }

    private boolean runConsoleLoop() {
        while (currentUser != null) {
            printMainMenu();
            int choice = readMenuChoice(1, 9, 9);
            System.out.println();
            switch (choice) {
                case 1 -> handleDashboardOverview();
                case 2 -> handleLiveRequestFeed();
                case 3 -> handleInspectRequest();
                case 4 -> executeTryMode(TrafficPipelineService.DEFAULT_TRY_MODE_REQUESTS);
                case 5 -> handleDetectionRules();
                case 6 -> handleBlockedIps();
                case 7 -> handleDatabaseMenu();
                case 8 -> {
                    System.out.println("  [AUTH] Signed out: " + currentUser.getEmail());
                    currentUser = null;
                    return true;
                }
                case 9 -> {
                    return false;
                }
                default -> System.out.println("  [!] Invalid option.");
            }
            if (currentUser != null) {
                pausePrompt();
            }
        }
        return true;
    }

    private void handleSignIn() {
        System.out.println(LINE_THIN);
        System.out.println("                                          SIGN IN");
        System.out.println(LINE_THIN);
        String email = readRequiredString("Email: ");
        String password = readRequiredString("Password: ");
        if (email.isEmpty() || password.isEmpty()) {
            return;
        }
        try {
            currentUser = facade.getAuthService().login(email, password);
            System.out.printf("%n  [SUCCESS] Signed in as %s [%s] (orgId=%d)%n",
                    currentUser.getEmail(),
                    currentUser.getRole().toUpperCase(),
                    currentUser.getOrgId());
        } catch (AuthenticationException e) {
            System.err.println("\n  [AUTH ERROR] " + e.getMessage());
        } catch (DatabaseException e) {
            System.err.println("\n  [DB ERROR] " + e.getMessage());
        }
    }

    private void handleRegister() {
        System.out.println(LINE_THIN);
        System.out.println("                                   REGISTER VIEWER ACCOUNT");
        System.out.println(LINE_THIN);
        String email = readRequiredString("Email: ");
        String password = readRequiredString("Password (min 8 chars): ");
        if (email.isEmpty() || password.isEmpty()) {
            return;
        }
        try {
            User created = facade.getAuthService().register(email, password, facade.getActiveOrgId());
            System.out.printf("%n  [SUCCESS] Registered viewer account: %s (id=%d, orgId=%d)%n",
                    created.getEmail(), created.getId(), created.getOrgId());
        } catch (InvalidDataException e) {
            System.err.println("\n  [VALIDATION ERROR] " + e.getMessage());
        } catch (DatabaseException e) {
            System.err.println("\n  [DB ERROR] " + e.getMessage());
        }
    }

    private void handleDashboardOverview() {
        System.out.println(LINE_WIDE);
        System.out.println("                                 THREATGATE DASHBOARD OVERVIEW");
        System.out.println(LINE_WIDE);
        try {
            DashboardStats stats = facade.getDashboardService().getStats(currentUser.getOrgId());
            System.out.printf("  +----------------------+----------------------+----------------------+----------------------+%n");
            System.out.printf("  | TOTAL REQUESTS       | BLOCKED              | ALLOWED              | ACTIVE IP BLOCKS     |%n");
            System.out.printf("  +----------------------+----------------------+----------------------+----------------------+%n");
            System.out.printf("  | %-20d | %-20d | %-20d | %-20d |%n",
                    stats.getTotalRequests(),
                    stats.getTotalBlocked(),
                    stats.getTotalAllowed(),
                    stats.getActiveBlockedIps());
            System.out.printf("  +----------------------+----------------------+----------------------+----------------------+%n%n");

            System.out.println("  Attacks & Traffic by Category (Last 24h):");
            List<CategoryCount> categories = stats.getByCategory();
            if (categories.isEmpty()) {
                System.out.println("    (No traffic recorded in the last 24 hours yet)");
            } else {
                long maxCount = categories.stream().mapToLong(CategoryCount::getCount).max().orElse(1L);
                for (CategoryCount entry : categories) {
                    int bars = (int) Math.max(1L, Math.round((entry.getCount() * 30.0) / Math.max(1L, maxCount)));
                    System.out.printf("    %-16s | %-30s (%d)%n",
                            formatCategoryLabel(entry.getCategory()),
                            "#".repeat(bars),
                            entry.getCount());
                }
            }

            System.out.println("\n  Allowed vs. Blocked Timeline (Last Hour):");
            List<TimelineBucket> timeline = stats.getTimeline();
            if (timeline.isEmpty()) {
                System.out.println("    (No activity in the last hour)");
            } else {
                System.out.println("    +---------+----------+----------+");
                System.out.println("    | MINUTE  | ALLOWED  | BLOCKED  |");
                System.out.println("    +---------+----------+----------+");
                for (TimelineBucket bucket : timeline) {
                    System.out.printf("    | %-7s | %-8d | %-8d |%n",
                            bucket.getBucket(), bucket.getAllowed(), bucket.getBlocked());
                }
                System.out.println("    +---------+----------+----------+");
            }
        } catch (DatabaseException e) {
            System.err.println("  [DB ERROR] Could not load dashboard stats: " + e.getMessage());
        }
    }

    private void handleLiveRequestFeed() {
        System.out.println(LINE_THIN);
        System.out.println("                                      LIVE REQUEST FEED");
        System.out.println(LINE_THIN);
        System.out.println("  [1] View Recent Requests (Newest First)");
        System.out.println("  [2] Filter & Paginate Logs (Stream API)");
        System.out.println("  [3] Distinct Blocked IP Addresses");
        System.out.println("  [4] Top High-Risk Events");
        System.out.print("  Select option [1-4]: ");
        int sub = readMenuChoice(1, 4, 1);

        try {
            int orgId = currentUser.getOrgId();
            switch (sub) {
                case 1 -> {
                    int limit = readInt("Number of recent logs [1-200]: ", 1, 200);
                    printLogTable(facade.getAttackLogService().listRecentLogs(orgId, limit));
                }
                case 2 -> {
                    String cat = readOptionalString("Category filter (all/sqli/xss/path_traversal/brute_force/none) [all]: ");
                    String act = readOptionalString("Action filter (all/allowed/blocked) [all]: ");
                    int page = readInt("Page number [1-100]: ", 1, 100);
                    int size = readInt("Page size [1-50]: ", 1, 50);
                    printLogTable(facade.getAttackLogService().getPagedLogs(
                            orgId,
                            page,
                            size,
                            cat.isEmpty() ? "all" : cat,
                            act.isEmpty() ? "all" : act
                    ));
                }
                case 3 -> {
                    List<String> ips = facade.getAttackLogService().getDistinctBlockedIps(orgId);
                    System.out.println("\n  Distinct Blocked IPs (" + ips.size() + "):");
                    if (ips.isEmpty()) {
                        System.out.println("    (None)");
                    } else {
                        ips.forEach(ip -> System.out.println("    - " + ip));
                    }
                }
                case 4 -> {
                    int limit = readInt("Top N high-risk events [1-50]: ", 1, 50);
                    printLogTable(facade.getAttackLogService().getTopHighRiskLogs(orgId, limit));
                }
                default -> System.out.println("  [!] Unknown option.");
            }
        } catch (DatabaseException e) {
            System.err.println("  [DB ERROR] Failed querying logs: " + e.getMessage());
        }
    }

    private void handleInspectRequest() {
        System.out.println(LINE_THIN);
        System.out.println("                                INSPECT SINGLE HTTP REQUEST");
        System.out.println(LINE_THIN);
        String ipRaw = readOptionalString("Client IP [127.0.0.1]: ");
        String ip = ipRaw.isEmpty() ? "127.0.0.1" : ipRaw;
        String methodRaw = readOptionalString("HTTP Method [GET]: ");
        String method = methodRaw.isEmpty() ? "GET" : methodRaw.toUpperCase();
        String url = readRequiredString("Path + Query (e.g. /api/users?id=1' OR '1'='1): ");
        if (url.isEmpty()) {
            return;
        }
        String body = readOptionalString("Request Body (optional): ");
        String ua = readOptionalString("User-Agent [threatgate-cli/1.0]: ");
        if (ua.isEmpty()) {
            ua = "threatgate-cli/1.0";
        }
        String referer = readOptionalString("Referer (optional): ");
        String cookie = readOptionalString("Cookie (optional): ");
        int loginStatus = 0;
        if (facade.getBruteForceService().isLoginPath(url)) {
            loginStatus = readInt("Simulated upstream login status (0=ignore, 200=ok, 401=fail): ", 0, 599);
        }

        InspectionRequest request = new InspectionRequest(
                currentUser.getOrgId(),
                ip,
                method,
                url,
                body,
                ua,
                referer,
                cookie,
                loginStatus
        );
        TrafficPipelineService.WafDecision decision =
                facade.getTrafficPipelineService().processSingleRequest(request);

        System.out.println("\n  +----------------------------------------------------------------------+");
        System.out.printf("  | Decision Status : %-50s |%n",
                decision.isBlocked()
                        ? "BLOCKED (HTTP " + decision.getHttpStatus() + ")"
                        : "ALLOWED (HTTP " + decision.getHttpStatus() + ")");
        System.out.printf("  | Category        : %-50s |%n", formatCategoryLabel(decision.getCategory()));
        System.out.printf("  | Risk Score      : %-50d |%n", decision.getRiskScore());
        System.out.printf("  | Reason          : %-50s |%n", truncate(decision.getReason(), 50));
        System.out.println("  +----------------------------------------------------------------------+");
    }

    private void executeTryMode(int totalRequests) {
        System.out.printf("  [TRY MODE] Generating and inspecting %d realistic requests via 4 consumer threads...%n",
                totalRequests);
        try {
            TrafficPipelineService.TryModeReport report =
                    facade.runTryModeDemo(currentUser.getOrgId(), totalRequests);
            System.out.println("\n  +----------------------------------------------------------------------+");
            System.out.printf("  | Submitted Requests : %-47d |%n", report.getSubmittedCount());
            System.out.printf("  | Processed & Saved  : %-47d |%n", report.getProcessedCount());
            System.out.printf("  | Allowed            : %-47d |%n", report.getAllowedCount());
            System.out.printf("  | Blocked            : %-47d |%n", report.getBlockedCount());
            System.out.printf("  | Elapsed Time       : %-44d ms |%n", report.getElapsedMs());
            System.out.println("  +----------------------------------------------------------------------+");
            System.out.println("\n  Category Breakdown (Persisted to DB):");
            for (Map.Entry<String, Long> entry : report.getCategoryBreakdown().entrySet()) {
                System.out.printf("    %-16s : %d%n",
                        formatCategoryLabel(entry.getKey()), entry.getValue());
            }
            try {
                printTableCountsSummary(facade.getDatabaseTableCounts());
            } catch (DatabaseException ignored) {
            }
            if (!report.getSampleDecisions().isEmpty()) {
                System.out.println("\n  Sample Request Decisions (First " + report.getSampleDecisions().size() + "):");
                printDecisionSampleTable(report.getSampleDecisions());
            }
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            System.err.println("  [INTERRUPTED] Try Mode generation interrupted.");
        }
    }

    private void printDecisionSampleTable(List<TrafficPipelineService.WafDecision> results) {
        System.out.println("  +----+-----------------+--------+------------------------------------------+-----------------+------+---------+");
        System.out.println("  | #  | IP ADDRESS      | METHOD | PATH                                     | CATEGORY        | RISK | ACTION  |");
        System.out.println("  +----+-----------------+--------+------------------------------------------+-----------------+------+---------+");
        int idx = 1;
        for (TrafficPipelineService.WafDecision d : results) {
            AttackLog log = d.getLog();
            System.out.printf("  | %-2d | %-15s | %-6s | %-40s | %-15s | %-4d | %-7s |%n",
                    idx++,
                    truncate(log.getIpAddress(), 15),
                    truncate(log.getMethod(), 6),
                    truncate(log.getPath(), 40),
                    truncate(formatCategoryLabel(log.getCategory()), 15),
                    log.getRiskScore(),
                    log.getAction().toUpperCase());
        }
        System.out.println("  +----+-----------------+--------+------------------------------------------+-----------------+------+---------+");
    }

    private void handleDetectionRules() {
        System.out.println(LINE_THIN);
        System.out.println("                                   DETECTION RULES ENGINE");
        System.out.println(LINE_THIN);
        System.out.println("  [1] View All Rules");
        System.out.println("  [2] Filter Rules by Category");
        System.out.println("  [3] Toggle Rule Active ON/OFF (Admin)");
        System.out.println("  [4] Change Rule Weight 1-100 (Admin)");
        System.out.println("  [5] Add Custom Regex Rule (Admin)");
        System.out.println("  [6] Delete Custom Rule (Admin)");
        System.out.print("  Select option [1-6]: ");
        int sub = readMenuChoice(1, 6, 1);

        int orgId = currentUser.getOrgId();
        try {
            switch (sub) {
                case 1 -> printRuleTable(facade.getRuleService().listRules(orgId));
                case 2 -> {
                    String cat = readRequiredString("Category (sqli/xss/path_traversal/other): ");
                    printRuleTable(facade.getRuleService().filterRulesByCategory(orgId, cat));
                }
                case 3 -> {
                    int ruleId = readInt("Rule ID to toggle: ", 1, Integer.MAX_VALUE);
                    DetectionRule existing = facade.getRuleService().findById(orgId, ruleId);
                    DetectionRule updated = facade.getRuleService().updateRule(
                            currentUser, ruleId, !existing.isActive(), null);
                    System.out.printf("  [SUCCESS] Rule #%d is now %s.%n",
                            updated.getId(), updated.isActive() ? "ON" : "OFF");
                }
                case 4 -> {
                    int ruleId = readInt("Rule ID to re-weight: ", 1, Integer.MAX_VALUE);
                    int weight = readInt("New weight [1-100]: ", 1, 100);
                    DetectionRule updated = facade.getRuleService().updateRule(
                            currentUser, ruleId, null, weight);
                    System.out.printf("  [SUCCESS] Rule #%d weight updated to %d.%n",
                            updated.getId(), updated.getWeight());
                }
                case 5 -> {
                    String cat = readRequiredString("Category (sqli/xss/path_traversal/other): ");
                    String pattern = readRequiredString("Java Regex Pattern: ");
                    int weight = readInt("Weight [1-100]: ", 1, 100);
                    String desc = readRequiredString("Description: ");
                    DetectionRule created = facade.getRuleService().addRule(currentUser, cat, pattern, weight, desc);
                    System.out.println("  [SUCCESS] Added rule #" + created.getId() + ": " + created.getDescription());
                }
                case 6 -> {
                    int ruleId = readInt("Rule ID to delete: ", 1, Integer.MAX_VALUE);
                    facade.getRuleService().deleteRule(currentUser, ruleId);
                    System.out.println("  [SUCCESS] Deleted rule #" + ruleId);
                }
                default -> System.out.println("  [!] Unknown option.");
            }
        } catch (UnauthorizedRoleException e) {
            System.err.println("\n  [ACCESS DENIED] " + e.getMessage());
        } catch (EntityNotFoundException | InvalidDataException | DatabaseException e) {
            System.err.println("\n  [ERROR] " + e.getMessage());
        }
    }

    private void handleBlockedIps() {
        System.out.println(LINE_THIN);
        System.out.println("                              BLOCKED IPS MANAGEMENT (ADMIN ONLY)");
        System.out.println(LINE_THIN);
        try {
            facade.getAuthService().requireRole(currentUser, "admin");
        } catch (UnauthorizedRoleException e) {
            System.err.println("  [ACCESS DENIED] " + e.getMessage());
            return;
        }

        System.out.println("  [1] View Active Blocked IPs");
        System.out.println("  [2] Manually Block an IP");
        System.out.println("  [3] Unblock IP by Record ID");
        System.out.println("  [4] Purge Expired IP Blocks Now");
        System.out.print("  Select option [1-4]: ");
        int sub = readMenuChoice(1, 4, 1);

        try {
            switch (sub) {
                case 1 -> printBlockedIpTable(facade.getBruteForceService().listBlockedIps(currentUser));
                case 2 -> {
                    String ip = readRequiredString("IP Address to block: ");
                    String reason = readOptionalString("Reason [Manual admin block]: ");
                    int mins = readInt("Duration in minutes (0 = Permanent): ", 0, 525600);
                    Long durationMs = mins > 0 ? mins * 60_000L : null;
                    BlockedIp blocked = facade.getBruteForceService().manualBlockIp(currentUser, ip, reason, durationMs);
                    System.out.println("  [SUCCESS] Blocked IP: " + blocked);
                }
                case 3 -> {
                    int blockId = readInt("Blocked IP Record ID to unblock: ", 1, Integer.MAX_VALUE);
                    BlockedIp removed = facade.getBruteForceService().unblockIp(currentUser, blockId);
                    System.out.println("  [SUCCESS] Unblocked IP " + removed.getIpAddress() + " and cleared sliding windows.");
                }
                case 4 -> {
                    int purged = facade.getBruteForceService().purgeExpired();
                    System.out.println("  [SUCCESS] Purged " + purged + " expired IP block(s).");
                }
                default -> System.out.println("  [!] Unknown option.");
            }
        } catch (UnauthorizedRoleException e) {
            System.err.println("  [ACCESS DENIED] " + e.getMessage());
        } catch (EntityNotFoundException | InvalidDataException | DatabaseException e) {
            System.err.println("  [ERROR] " + e.getMessage());
        }
    }

    private void handleDatabaseMenu() {
        System.out.println(LINE_WIDE);
        System.out.println("                      DATABASE EXPLORER (EXTRACT & LIST SAVED DB TABLES)");
        System.out.println(LINE_WIDE);
        DatabaseConfig cfg = facade.getDatabaseConfig();
        System.out.println("  JDBC Driver  : " + cfg.getDriver());
        System.out.println("  JDBC URL     : " + cfg.getUrl());
        System.out.println("  Database     : " + cfg.getDatabaseName() + " (user " + cfg.getUser() + ")");
        System.out.println("  Status       : " + (facade.isDatabaseActive() ? "MySQL CONNECTED" : "DISCONNECTED"));

        try {
            printTableCountsSummary(facade.getDatabaseTableCounts());
        } catch (DatabaseException e) {
            System.err.println("  [DB ERROR] Could not query table counts: " + e.getMessage());
        }

        System.out.println(LINE_THIN);
        System.out.println("  [1] Extract & List All Saved Tables Overview");
        System.out.println("  [2] Extract & List 'orgs' Table from DB");
        System.out.println("  [3] Extract & List 'users' Table from DB (Admin)");
        System.out.println("  [4] Extract & List 'rules' Table from DB");
        System.out.println("  [5] Extract & List 'attack_logs' Table from DB");
        System.out.println("  [6] Extract & List 'blocked_ips' Table from DB (Admin)");
        System.out.println("  [7] Export Entire Database to CSV Files (Admin)");
        System.out.println("  [8] Import Rules from CSV into DB (Admin)");
        System.out.println("  [9] Import Rules from Token File into DB - StreamTokenizer (Admin)");
        System.out.println("  [10] Write & Read Binary Audit Snapshot - Byte Streams (Admin)");
        System.out.println("  [11] Backup a File Byte-by-Byte (Admin)");
        System.out.print("  Select option [1-11]: ");
        int sub = readMenuChoice(1, 11, 1);

        int orgId = currentUser.getOrgId();
        try {
            switch (sub) {
                case 1 -> {
                    System.out.println("\n  --- ORGS TABLE ---");
                    printOrganizationTable(facade.extractAllOrganizations());
                    if (currentUser.isAdmin()) {
                        System.out.println("\n  --- USERS TABLE ---");
                        printUserTable(facade.extractAllUsers(currentUser));
                    }
                    System.out.println("\n  --- RULES TABLE ---");
                    printRuleTable(facade.extractAllRules(orgId));
                    System.out.println("\n  --- ATTACK_LOGS TABLE ---");
                    printLogTable(facade.extractAllAttackLogs(orgId));
                    if (currentUser.isAdmin()) {
                        System.out.println("\n  --- BLOCKED_IPS TABLE ---");
                        printBlockedIpTable(facade.extractActiveBlockedIps(currentUser));
                    }
                }
                case 2 -> printOrganizationTable(facade.extractAllOrganizations());
                case 3 -> printUserTable(facade.extractAllUsers(currentUser));
                case 4 -> printRuleTable(facade.extractAllRules(orgId));
                case 5 -> printLogTable(facade.extractAllAttackLogs(orgId));
                case 6 -> printBlockedIpTable(facade.extractActiveBlockedIps(currentUser));
                case 7 -> {
                    facade.exportEntireDatabaseToCsv(orgId, currentUser);
                    System.out.println("  [SUCCESS] Extracted all DB tables to CSV files in " + facade.getDataDirectory());
                }
                case 8 -> {
                    String path = readOptionalString("CSV path [" + facade.getRulesCsvPath() + "]: ");
                    ThreatGateFacade.ImportSummary summary =
                            facade.importRulesFromCsv(currentUser, path.isEmpty() ? facade.getRulesCsvPath() : path);
                    System.out.printf("  [SUCCESS] Imported %d new rule(s), skipped %d duplicate/invalid.%n",
                            summary.getAdded(), summary.getSkipped());
                }
                case 9 -> {
                    String path = readOptionalString("Token file path [" + facade.getTokenizedRulesPath() + "]: ");
                    String effective = path.isEmpty() ? facade.getTokenizedRulesPath() : path;
                    if (!new File(effective).exists() && path.isEmpty()) {
                        facade.getFilePersistenceService().writeSampleTokenizedRulesFile(effective);
                        System.out.println("  [INFO] Created sample token file: " + effective);
                    }
                    ThreatGateFacade.ImportSummary summary = facade.importTokenizedRules(currentUser, effective);
                    System.out.printf("  [SUCCESS] Imported %d new rule(s), skipped %d duplicate/invalid.%n",
                            summary.getAdded(), summary.getSkipped());
                }
                case 10 -> {
                    facade.writeAuditSnapshot(currentUser, facade.getAuditSnapshotPath());
                    FilePersistenceService.AuditSnapshotSummary snap = facade.readAuditSnapshot(facade.getAuditSnapshotPath());
                    System.out.printf("  [SUCCESS] Snapshot saved: total=%d blocked=%d allowed=%d activeIpBlocks=%d logs=%d%n",
                            snap.getTotalRequests(), snap.getTotalBlocked(), snap.getTotalAllowed(),
                            snap.getActiveBlockedIps(), snap.getLogPreviews().size());
                }
                case 11 -> {
                    String source = readRequiredString("Source file path: ");
                    String target = readRequiredString("Backup file path: ");
                    long copied = facade.copyFile(currentUser, source, target);
                    System.out.println("  [SUCCESS] Copied " + copied + " byte(s) to " + target);
                }
                default -> System.out.println("  [!] Unknown option.");
            }
        } catch (UnauthorizedRoleException e) {
            System.err.println("\n  [ACCESS DENIED] " + e.getMessage());
        } catch (DatabaseException | IOException e) {
            System.err.println("\n  [ERROR] " + e.getMessage());
        }
    }

    private void printLandingBanner() {
        System.out.println(LINE_WIDE);
        System.out.println("                THREATGATE - REVERSE-PROXY WEB APPLICATION FIREWALL (JAVA CLI)");
        System.out.println("      Real-time protection against SQL injection, XSS, path traversal, and brute-force attacks.");
        System.out.println(LINE_WIDE);
    }

    private void printStorageBanner() {
        if (facade.isDatabaseActive()) {
            System.out.println("  [Database] MySQL JDBC CONNECTED -> " + facade.getDatabaseConfig().getUrl());
        } else {
            System.out.println("  [Database] MySQL DISCONNECTED");
        }
    }

    private String getStorageModeLabel() {
        return facade.isDatabaseActive() ? "MYSQL-JDBC" : "DISCONNECTED";
    }

    private void printMainMenu() {
        System.out.println(LINE_WIDE);
        System.out.printf("  THREATGATE CONSOLE | User: %s [%s] | Mode: %s | Sim: %s%n",
                currentUser.getEmail(),
                currentUser.getRole().toUpperCase(),
                getStorageModeLabel(),
                facade.getTrafficPipelineService().isSimulationRunning() ? "RUNNING" : "IDLE");
        System.out.println(LINE_WIDE);
        System.out.println("  [1]  Dashboard Overview (Stat Cards, 24h Category Chart, 1h Timeline)");
        System.out.println("  [2]  Live Request Feed (Recent, Stream Filter/Pagination, High-Risk)");
        System.out.println("  [3]  Inspect Single HTTP Request (Interactive WAF Engine)");
        System.out.println("  [4]  Try Mode (500-Request Demo Dataset)");
        System.out.println("  [5]  Detection Rules (View & Admin Live Controls)");
        System.out.println("  [6]  Blocked IPs Management (Admin Only)");
        System.out.println("  [7]  Database Explorer (Extract & List Saved DB Tables)");
        System.out.println("  [8]  Sign Out");
        System.out.println("  [9]  Save & Exit");
        System.out.println(LINE_WIDE);
        System.out.print("  Select an option [1-9]: ");
    }

    private void printGoodbyeBanner() {
        System.out.println(LINE_WIDE);
        System.out.println("                     ThreatGate CLI safely shut down. All state persisted.");
        System.out.println(LINE_WIDE);
    }

    private void printTableCountsSummary(Map<String, Long> counts) {
        System.out.println("  +----------------+------------+");
        System.out.println("  | SAVED TABLE    | ROW COUNT  |");
        System.out.println("  +----------------+------------+");
        for (Map.Entry<String, Long> entry : counts.entrySet()) {
            System.out.printf("  | %-14s | %-10d |%n", entry.getKey(), entry.getValue());
        }
        System.out.println("  +----------------+------------+");
    }

    private void printOrganizationTable(List<Organization> organizations) {
        if (organizations.isEmpty()) {
            System.out.println("  No organizations stored.");
            return;
        }
        SimpleDateFormat dtFormat = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
        System.out.println("  +----+--------------------------+---------------------+");
        System.out.println("  | ID | ORGANIZATION NAME        | CREATED AT          |");
        System.out.println("  +----+--------------------------+---------------------+");
        for (Organization org : organizations) {
            String createdStr = org.getCreatedAt() != null
                    ? dtFormat.format(new Date(org.getCreatedAt().getTime()))
                    : "-";
            System.out.printf("  | %-2d | %-24s | %-19s |%n",
                    org.getId(), truncate(org.getName(), 24), createdStr);
        }
        System.out.println("  +----+--------------------------+---------------------+");
    }

    private void printUserTable(List<User> users) {
        if (users.isEmpty()) {
            System.out.println("  No users stored.");
            return;
        }
        SimpleDateFormat dtFormat = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
        System.out.println("  +----+--------+----------------------------------+--------+---------------------+");
        System.out.println("  | ID | ORG ID | EMAIL                            | ROLE   | CREATED AT          |");
        System.out.println("  +----+--------+----------------------------------+--------+---------------------+");
        for (User user : users) {
            String createdStr = user.getCreatedAt() != null
                    ? dtFormat.format(new Date(user.getCreatedAt().getTime()))
                    : "-";
            System.out.printf("  | %-2d | %-6d | %-32s | %-6s | %-19s |%n",
                    user.getId(),
                    user.getOrgId(),
                    truncate(user.getEmail(), 32),
                    user.getRole().toUpperCase(),
                    createdStr);
        }
        System.out.println("  +----+--------+----------------------------------+--------+---------------------+");
    }

    private void printLogTable(List<AttackLog> logs) {
        if (logs.isEmpty()) {
            System.out.println("  No request logs matched.");
            return;
        }
        SimpleDateFormat timeFormat = new SimpleDateFormat("HH:mm:ss");
        System.out.println("  +------+----------+-----------------+--------+----------------------------------+-----------------+------+---------+");
        System.out.println("  | ID   | TIME     | IP ADDRESS      | METHOD | PATH                             | CATEGORY        | RISK | ACTION  |");
        System.out.println("  +------+----------+-----------------+--------+----------------------------------+-----------------+------+---------+");
        for (AttackLog log : logs) {
            String timeStr = log.getCreatedAt() != null ? timeFormat.format(new Date(log.getCreatedAt().getTime())) : "--";
            System.out.printf("  | %-4d | %-8s | %-15s | %-6s | %-32s | %-15s | %-4d | %-7s |%n",
                    log.getId(),
                    timeStr,
                    truncate(log.getIpAddress(), 15),
                    truncate(log.getMethod(), 6),
                    truncate(log.getPath(), 32),
                    truncate(formatCategoryLabel(log.getCategory()), 15),
                    log.getRiskScore(),
                    log.getAction().toUpperCase());
        }
        System.out.println("  +------+----------+-----------------+--------+----------------------------------+-----------------+------+---------+");
        System.out.println("  Rows displayed: " + logs.size());
    }

    private void printRuleTable(List<DetectionRule> rules) {
        if (rules.isEmpty()) {
            System.out.println("  No detection rules found.");
            return;
        }
        System.out.println("  +----+-----------------+--------+--------+--------------------------------------+------------------------------+");
        System.out.println("  | ID | CATEGORY        | WEIGHT | ACTIVE | WHAT IT CATCHES                      | PATTERN                      |");
        System.out.println("  +----+-----------------+--------+--------+--------------------------------------+------------------------------+");
        for (DetectionRule rule : rules) {
            System.out.printf("  | %-2d | %-15s | %-6d | %-6s | %-36s | %-28s |%n",
                    rule.getId(),
                    truncate(formatCategoryLabel(rule.getCategory()), 15),
                    rule.getWeight(),
                    rule.isActive() ? "ON" : "OFF",
                    truncate(rule.getDescription(), 36),
                    truncate(rule.getPattern(), 28));
        }
        System.out.println("  +----+-----------------+--------+--------+--------------------------------------+------------------------------+");
        System.out.println("  Total rules listed: " + rules.size());
    }

    private void printBlockedIpTable(List<BlockedIp> blocks) {
        if (blocks.isEmpty()) {
            System.out.println("  No active blocked IPs right now.");
            return;
        }
        SimpleDateFormat dtFormat = new SimpleDateFormat("yyyy-MM-dd HH:mm:ss");
        System.out.println("  +----+-----------------+--------------------------------------+---------------------+---------------------+");
        System.out.println("  | ID | IP ADDRESS      | REASON                               | BLOCKED AT          | EXPIRES AT          |");
        System.out.println("  +----+-----------------+--------------------------------------+---------------------+---------------------+");
        for (BlockedIp block : blocks) {
            String blockedStr = block.getBlockedAt() != null ? dtFormat.format(new Date(block.getBlockedAt().getTime())) : "-";
            String expiresStr = block.getExpiresAt() != null
                    ? dtFormat.format(new Date(block.getExpiresAt().getTime()))
                    : "Permanent";
            System.out.printf("  | %-2d | %-15s | %-36s | %-19s | %-19s |%n",
                    block.getId(),
                    truncate(block.getIpAddress(), 15),
                    truncate(block.getReason() != null ? block.getReason() : "-", 36),
                    blockedStr,
                    expiresStr);
        }
        System.out.println("  +----+-----------------+--------------------------------------+---------------------+---------------------+");
    }

    private String formatCategoryLabel(String category) {
        if (category == null) {
            return "Normal";
        }
        return switch (category.toLowerCase()) {
            case "sqli" -> "SQL Injection";
            case "xss" -> "XSS";
            case "path_traversal" -> "Path Traversal";
            case "brute_force" -> "Brute Force";
            case "other" -> "Other";
            default -> "Normal";
        };
    }

    private String truncate(String value, int maxLength) {
        if (value == null) {
            return "";
        }
        if (value.length() <= maxLength) {
            return value;
        }
        return value.substring(0, Math.max(0, maxLength - 3)) + "...";
    }

    private void pausePrompt() {
        System.out.print("\n  Press [Enter] to continue...");
        if (scanner.hasNextLine()) {
            scanner.nextLine();
        }
        System.out.println();
    }

    private int readMenuChoice(int min, int max, int eofFallback) {
        while (true) {
            if (!scanner.hasNextLine()) {
                return eofFallback;
            }
            String input = scanner.nextLine().trim();
            try {
                int value = Integer.parseInt(input);
                if (value >= min && value <= max) {
                    return value;
                }
                System.out.printf("  [!] Please enter a number between %d and %d: ", min, max);
            } catch (NumberFormatException e) {
                System.out.printf("  [!] Invalid number. Please enter [%d-%d]: ", min, max);
            }
        }
    }

    private int readInt(String prompt, int min, int max) {
        while (true) {
            System.out.print("  " + prompt);
            if (!scanner.hasNextLine()) {
                return min;
            }
            String input = scanner.nextLine().trim();
            try {
                int value = Integer.parseInt(input);
                if (value >= min && value <= max) {
                    return value;
                }
                System.out.printf("  [!] Value must be between %d and %d.%n", min, max);
            } catch (NumberFormatException e) {
                System.out.println("  [!] Invalid integer input.");
            }
        }
    }

    private String readRequiredString(String prompt) {
        while (true) {
            System.out.print("  " + prompt);
            if (!scanner.hasNextLine()) {
                return "";
            }
            String input = scanner.nextLine().trim();
            if (!input.isEmpty()) {
                return input;
            }
            System.out.println("  [!] This field cannot be blank.");
        }
    }

    private String readOptionalString(String prompt) {
        System.out.print("  " + prompt);
        if (!scanner.hasNextLine()) {
            return "";
        }
        return scanner.nextLine().trim();
    }
}
