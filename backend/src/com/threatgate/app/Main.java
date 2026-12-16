package com.threatgate.app;

import com.threatgate.exception.ThreatGateException.AuthenticationException;
import com.threatgate.exception.ThreatGateException.DatabaseException;
import com.threatgate.exception.ThreatGateException.UnauthorizedRoleException;
import com.threatgate.model.Models.AttackLog;
import com.threatgate.model.Models.BlockedIp;
import com.threatgate.model.Models.CategoryCount;
import com.threatgate.model.Models.DashboardStats;
import com.threatgate.model.Models.DetectionRule;
import com.threatgate.model.Models.InspectionRequest;
import com.threatgate.model.Models.User;
import com.threatgate.service.AuthService;
import com.threatgate.service.ThreatGateFacade;
import com.threatgate.service.TrafficPipelineService;
import java.io.File;
import java.util.List;
import java.util.Map;
import java.util.Scanner;

/**
 * ThreatGate Interactive Java CLI Console with 6 live showcase features + Try Mode.
 */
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
        System.out.println(LINE_WIDE);
        System.out.println("                THREATGATE - REVERSE-PROXY WEB APPLICATION FIREWALL (JAVA CLI)");
        System.out.println("      Real-time protection against SQL injection, XSS, path traversal, and brute-force attacks.");
        System.out.println(LINE_WIDE);
        boolean appRunning = true;

        while (appRunning) {
            if (currentUser == null) {
                appRunning = runAuthGate();
            } else {
                appRunning = runConsoleLoop();
            }
        }
        System.out.println(LINE_WIDE);
        System.out.println("                     ThreatGate CLI safely shut down. All state persisted.");
        System.out.println(LINE_WIDE);
    }

    private boolean runAuthGate() {
        System.out.println(LINE_WIDE);
        System.out.println("                                   THREATGATE CONSOLE - SIGN IN");
        System.out.println(LINE_WIDE);
        System.out.println("  [Database] MySQL JDBC CONNECTED -> " + facade.getDatabaseConfig().getUrl());
        System.out.println("  Admin  : " + AuthService.DEFAULT_ADMIN_EMAIL + " / " + AuthService.DEFAULT_ADMIN_PASSWORD);
        System.out.println("  Viewer : " + AuthService.DEFAULT_VIEWER_EMAIL + " / " + AuthService.DEFAULT_VIEWER_PASSWORD);
        System.out.println(LINE_THIN);
        System.out.println("  [1] Sign In (Admin / Viewer)");
        System.out.println("  [2] Try Mode Start (500-Request Demo Dataset)");
        System.out.println("  [3] Exit");
        System.out.println(LINE_WIDE);
        System.out.print("  Select an option [1-3]: ");

        int choice = readMenuChoice(1, 3, 3);
        System.out.println();
        switch (choice) {
            case 1 -> handleSignIn();
            case 2 -> handleQuickTryMode();
            case 3 -> {
                return false;
            }
            default -> System.out.println("  [!] Invalid option.");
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
        } catch (AuthenticationException | DatabaseException e) {
            System.err.println("  [AUTH ERROR] Could not start Try Mode: " + e.getMessage());
            currentUser = null;
        }
    }

    private boolean runConsoleLoop() {
        while (currentUser != null) {
            System.out.println(LINE_WIDE);
            System.out.printf("  THREATGATE CONSOLE | User: %s [%s] | DB: %s%n",
                    currentUser.getEmail(),
                    currentUser.getRole().toUpperCase(),
                    facade.getDatabaseConfig().getDatabaseName());
            System.out.println(LINE_WIDE);
            System.out.println("  [1] Single Request Check (Inspect HTTP Request)");
            System.out.println("  [2] View OWASP CRS Detection Rules");
            System.out.println("  [3] View Database Tables & Row Counts");
            System.out.println("  [4] View Security Summary & Blocked IPs");
            System.out.println("  [5] View Recent Attack Logs (Latest 15)");
            System.out.println("  [6] Try Mode Start (500-Request Demo Dataset)");
            System.out.println("  [7] Sign Out");
            System.out.println("  [8] Exit");
            System.out.println(LINE_WIDE);
            System.out.print("  Select an option [1-8]: ");

            int choice = readMenuChoice(1, 8, 8);
            System.out.println();
            switch (choice) {
                case 1 -> handleInspectRequest();
                case 2 -> handleViewRules();
                case 3 -> handleViewDatabaseTables();
                case 4 -> handleViewSecuritySummary();
                case 5 -> handleViewRecentLogs();
                case 6 -> executeTryMode(TrafficPipelineService.DEFAULT_TRY_MODE_REQUESTS);
                case 7 -> {
                    System.out.println("  [AUTH] Signed out: " + currentUser.getEmail());
                    currentUser = null;
                    return true;
                }
                case 8 -> {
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
                currentUser.getOrgId(), ip, method, url, body, ua, referer, cookie, loginStatus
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

    private void handleViewRules() {
        System.out.println(LINE_THIN);
        System.out.println("                               OWASP CRS DETECTION RULES");
        System.out.println(LINE_THIN);
        try {
            facade.getRuleService().loadFromDatabase(currentUser.getOrgId());
        } catch (DatabaseException ignored) {
        }
        List<DetectionRule> rules = facade.getRuleService().listRules(currentUser.getOrgId());
        long activeCount = rules.stream().filter(DetectionRule::isActive).count();
        System.out.printf("  Total Rules Loaded: %d | Active Rules: %d | Block Threshold: %d%n%n",
                rules.size(), activeCount, facade.getDetectionEngine().getBlockThreshold());
        System.out.println("  +----+-----------------+----+--------+-------------------------------------------------------+");
        System.out.println("  | ID | CATEGORY        | WT | ACTIVE | DESCRIPTION                                           |");
        System.out.println("  +----+-----------------+----+--------+-------------------------------------------------------+");
        for (DetectionRule rule : rules) {
            System.out.printf("  | %-2d | %-15s | %-2d | %-6s | %-53s |%n",
                    rule.getId(),
                    truncate(formatCategoryLabel(rule.getCategory()), 15),
                    rule.getWeight(),
                    rule.isActive() ? "YES" : "NO",
                    truncate(rule.getDescription(), 53));
        }
        System.out.println("  +----+-----------------+----+--------+-------------------------------------------------------+");
    }

    private void handleViewDatabaseTables() {
        System.out.println(LINE_THIN);
        System.out.println("                            MYSQL DATABASE TABLES & ROW COUNTS");
        System.out.println(LINE_THIN);
        try {
            Map<String, Long> tableCounts = facade.getDatabaseTableCounts();
            System.out.printf("  Active MySQL Database : %s%n", facade.getDatabaseConfig().getDatabaseName());
            System.out.printf("  Total Tables Used     : %d%n%n", tableCounts.size());
            System.out.println("  +----+------------------------+--------------+");
            System.out.println("  | #  | TABLE NAME             | ROW COUNT    |");
            System.out.println("  +----+------------------------+--------------+");
            int idx = 1;
            for (Map.Entry<String, Long> entry : tableCounts.entrySet()) {
                System.out.printf("  | %-2d | %-22s | %-12d |%n",
                        idx++, truncate(entry.getKey(), 22), entry.getValue());
            }
            System.out.println("  +----+------------------------+--------------+");
        } catch (DatabaseException e) {
            System.err.println("  [DB ERROR] Could not inspect MySQL tables: " + e.getMessage());
        }
    }

    private void handleViewSecuritySummary() {
        System.out.println(LINE_THIN);
        System.out.println("                           SECURITY TELEMETRY SUMMARY & BLOCKED IPS");
        System.out.println(LINE_THIN);
        try {
            DashboardStats stats = facade.getDashboardService().getStats(currentUser.getOrgId());
            double blockRate = stats.getTotalRequests() > 0
                    ? (stats.getTotalBlocked() * 100.0) / stats.getTotalRequests()
                    : 0.0;
            System.out.println("  +----------------------------------------------------------------------+");
            System.out.printf("  | Total Requests    : %-48d |%n", stats.getTotalRequests());
            System.out.printf("  | Allowed Requests  : %-48d |%n", stats.getTotalAllowed());
            System.out.printf("  | Blocked Requests  : %-48s |%n",
                    stats.getTotalBlocked() + String.format(" (%.1f%%)", blockRate));
            System.out.printf("  | Active IP Bans    : %-48d |%n", stats.getActiveBlockedIps());
            System.out.println("  +----------------------------------------------------------------------+");

            if (!stats.getByCategory().isEmpty()) {
                System.out.println("\n  24h Traffic Breakdown by Category:");
                for (CategoryCount entry : stats.getByCategory()) {
                    System.out.printf("    %-16s : %d%n",
                            formatCategoryLabel(entry.getCategory()), entry.getCount());
                }
            }

            if (currentUser.isAdmin()) {
                List<BlockedIp> blockedIps = facade.getBruteForceService().listBlockedIps(currentUser);
                System.out.println("\n  Active Blocked IPs (" + blockedIps.size() + "):");
                if (blockedIps.isEmpty()) {
                    System.out.println("    (none)");
                } else {
                    System.out.println("  +-----------------+------------------------------------------+-----------------------+");
                    System.out.println("  | IP ADDRESS      | REASON                                   | EXPIRES AT            |");
                    System.out.println("  +-----------------+------------------------------------------+-----------------------+");
                    for (BlockedIp block : blockedIps) {
                        System.out.printf("  | %-15s | %-40s | %-21s |%n",
                                truncate(block.getIpAddress(), 15),
                                truncate(block.getReason(), 40),
                                truncate(block.getExpiresAt() != null ? block.getExpiresAt().toString() : "Permanent", 21));
                    }
                    System.out.println("  +-----------------+------------------------------------------+-----------------------+");
                }
            }
        } catch (UnauthorizedRoleException | DatabaseException e) {
            System.err.println("  [ERROR] " + e.getMessage());
        }
    }

    private void handleViewRecentLogs() {
        System.out.println(LINE_THIN);
        System.out.println("                              RECENT ATTACK LOGS (LATEST 15)");
        System.out.println(LINE_THIN);
        try {
            List<AttackLog> logs = facade.getAttackLogService().listRecentLogs(currentUser.getOrgId(), 15);
            if (logs.isEmpty()) {
                System.out.println("  No logs recorded yet. Run option [1] or [6] to generate inspection traffic.");
                return;
            }
            System.out.println("  +----+-----------------+--------+------------------------------------------+-----------------+------+---------+");
            System.out.println("  | #  | IP ADDRESS      | METHOD | PATH                                     | CATEGORY        | RISK | ACTION  |");
            System.out.println("  +----+-----------------+--------+------------------------------------------+-----------------+------+---------+");
            int idx = 1;
            for (AttackLog log : logs) {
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
        } catch (DatabaseException e) {
            System.err.println("  [DB ERROR] Failed to load recent attack logs: " + e.getMessage());
        }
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
            System.out.println("\n  Category Breakdown (Persisted to MySQL):");
            for (Map.Entry<String, Long> entry : report.getCategoryBreakdown().entrySet()) {
                System.out.printf("    %-16s : %d%n",
                        formatCategoryLabel(entry.getKey()), entry.getValue());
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
