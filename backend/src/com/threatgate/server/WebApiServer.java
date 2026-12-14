package com.threatgate.server;

import com.sun.net.httpserver.Headers;
import com.sun.net.httpserver.HttpExchange;
import com.sun.net.httpserver.HttpServer;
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
import com.threatgate.model.TimelineBucket;
import com.threatgate.model.User;
import com.threatgate.service.ThreatGateFacade;
import com.threatgate.service.TrafficPipelineService;
import java.io.ByteArrayOutputStream;
import java.io.File;
import java.io.IOException;
import java.io.InputStream;
import java.io.OutputStream;
import java.net.InetSocketAddress;
import java.net.URLDecoder;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.time.Instant;
import java.util.ArrayList;
import java.util.Base64;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;

public final class WebApiServer {
    private static final int DEFAULT_PORT = 4000;
    private static final SecureRandom RANDOM = new SecureRandom();

    private final ThreatGateFacade facade;
    private final Map<String, User> activeTokens = new LinkedHashMap<>();
    private final HttpServer server;

    public WebApiServer(ThreatGateFacade facade, int port) throws IOException {
        this.facade = facade;
        this.server = HttpServer.create(new InetSocketAddress(port), 0);
        this.server.setExecutor(null);
        registerRoutes();
    }

    public static void main(String[] args) throws Exception {
        String baseDir = resolveBackendBaseDir();
        String dataDir = baseDir + File.separator + "data";
        String configPath = baseDir + File.separator + "db.properties";
        String examplePath = baseDir + File.separator + "db.properties.example";
        int port = resolvePort(args);

        ThreatGateFacade facade = new ThreatGateFacade(dataDir, configPath, examplePath);
        if (!facade.isDatabaseActive()) {
            System.err.println("  [EXIT] Could not connect to MySQL: " + facade.getDatabaseConnection().getLastError());
            System.err.println("  Start MySQL and set db.user / db.password in backend/db.properties, then run again.");
            facade.shutdown();
            return;
        }
        WebApiServer apiServer = new WebApiServer(facade, port);
        Runtime.getRuntime().addShutdownHook(new Thread(() -> {
            apiServer.stop();
            facade.shutdown();
        }, "threatgate-web-shutdown"));

        apiServer.start();
        System.out.println("===================================================================================");
        System.out.println("  THREATGATE JAVA WEB API BRIDGE RUNNING ON http://localhost:" + port);
        System.out.println("  Database Mode: " + (facade.isDatabaseActive() ? facade.getDatabaseConfig().getUrl() : "MySQL DISCONNECTED"));
        System.out.println("  Frontend CORS: Enabled for React/Vite UI (http://localhost:5173)");
        System.out.println("===================================================================================");
        Thread.currentThread().join();
    }

    public void start() {
        server.start();
    }

    public void stop() {
        server.stop(0);
    }

    public int getPort() {
        return server.getAddress().getPort();
    }

    private void registerRoutes() {
        server.createContext("/api/", this::handleApi);
    }

    private void handleApi(HttpExchange exchange) throws IOException {
        addCorsHeaders(exchange.getResponseHeaders());
        String method = exchange.getRequestMethod().toUpperCase();
        if ("OPTIONS".equals(method)) {
            exchange.sendResponseHeaders(204, -1);
            exchange.close();
            return;
        }

        String path = exchange.getRequestURI().getPath();
        String query = exchange.getRequestURI().getRawQuery();
        try {
            if ("/api/health".equals(path) && "GET".equals(method)) {
                sendJson(exchange, 200, mapOf("ok", true, "databaseActive", facade.isDatabaseActive()));
                return;
            }
            if ("/api/auth/login".equals(path) && "POST".equals(method)) {
                handleLogin(exchange);
                return;
            }
            if ("/api/auth/register".equals(path) && "POST".equals(method)) {
                handleRegister(exchange);
                return;
            }

            User actor = authenticate(exchange);
            if (actor == null) {
                sendError(exchange, 401, "Authentication required.");
                return;
            }

            if ("/api/dashboard/stats".equals(path) && "GET".equals(method)) {
                handleStats(exchange, actor);
            } else if ("/api/dashboard/logs".equals(path) && "GET".equals(method)) {
                handleLogs(exchange, actor, query);
            } else if ("/api/dashboard/rules".equals(path) && "GET".equals(method)) {
                handleListRules(exchange, actor);
            } else if ("/api/dashboard/rules".equals(path) && "POST".equals(method)) {
                handleAddRule(exchange, actor);
            } else if (path.startsWith("/api/dashboard/rules/") && "PATCH".equals(method)) {
                handlePatchRule(exchange, actor, extractTrailingId(path, "/api/dashboard/rules/"));
            } else if (path.startsWith("/api/dashboard/rules/") && "DELETE".equals(method)) {
                handleDeleteRule(exchange, actor, extractTrailingId(path, "/api/dashboard/rules/"));
            } else if ("/api/dashboard/blocked-ips".equals(path) && "GET".equals(method)) {
                handleListBlockedIps(exchange, actor);
            } else if ("/api/dashboard/blocked-ips".equals(path) && "POST".equals(method)) {
                handleBlockIp(exchange, actor);
            } else if (path.startsWith("/api/dashboard/blocked-ips/") && "DELETE".equals(method)) {
                handleUnblockIp(exchange, actor, extractTrailingId(path, "/api/dashboard/blocked-ips/"));
            } else if ("/api/waf/inspect".equals(path) && "POST".equals(method)) {
                handleInspect(exchange, actor);
            } else if ("/api/waf/try-mode".equals(path) && "POST".equals(method)) {
                handleTryMode(exchange, actor);
            } else {
                sendError(exchange, 404, "Endpoint not found.");
            }
        } catch (AuthenticationException e) {
            sendError(exchange, 401, e.getMessage());
        } catch (UnauthorizedRoleException e) {
            sendError(exchange, 403, e.getMessage());
        } catch (EntityNotFoundException e) {
            sendError(exchange, 404, e.getMessage());
        } catch (InvalidDataException | IllegalArgumentException e) {
            sendError(exchange, 400, e.getMessage());
        } catch (DatabaseException e) {
            sendError(exchange, 500, e.getMessage());
        } catch (InterruptedException e) {
            Thread.currentThread().interrupt();
            sendError(exchange, 500, "Operation interrupted.");
        } catch (RuntimeException e) {
            sendError(exchange, 500, e.getMessage() != null ? e.getMessage() : "Internal server error.");
        }
    }

    private void handleLogin(HttpExchange exchange)
            throws IOException, AuthenticationException, DatabaseException {
        Map<String, Object> body = readJsonBody(exchange);
        String email = getString(body, "email", "");
        String password = getString(body, "password", "");
        User user = facade.getAuthService().login(email, password);
        String token = issueToken(user);
        sendJson(exchange, 200, mapOf("token", token, "user", toUserMap(user)));
    }

    private void handleRegister(HttpExchange exchange)
            throws IOException, InvalidDataException, DatabaseException {
        Map<String, Object> body = readJsonBody(exchange);
        String email = getString(body, "email", "");
        String password = getString(body, "password", "");
        User user = facade.getAuthService().register(email, password, facade.getActiveOrgId());
        String token = issueToken(user);
        sendJson(exchange, 201, mapOf("token", token, "user", toUserMap(user)));
    }

    private void handleStats(HttpExchange exchange, User actor)
            throws IOException, DatabaseException {
        DashboardStats stats = facade.getDashboardService().getStats(actor.getOrgId());
        List<Map<String, Object>> byCategory = new ArrayList<>();
        for (CategoryCount entry : stats.getByCategory()) {
            byCategory.add(mapOf("category", entry.getCategory(), "count", entry.getCount()));
        }
        List<Map<String, Object>> timeline = new ArrayList<>();
        for (TimelineBucket bucket : stats.getTimeline()) {
            timeline.add(mapOf(
                    "bucket", bucket.getBucket(),
                    "allowed", bucket.getAllowed(),
                    "blocked", bucket.getBlocked()
            ));
        }
        Map<String, Object> payload = new LinkedHashMap<>();
        payload.put("totalRequests", stats.getTotalRequests());
        payload.put("totalBlocked", stats.getTotalBlocked());
        payload.put("totalAllowed", stats.getTotalAllowed());
        payload.put("activeBlockedIps", stats.getActiveBlockedIps());
        payload.put("byCategory", byCategory);
        payload.put("timeline", timeline);
        sendJson(exchange, 200, payload);
    }

    private void handleLogs(HttpExchange exchange, User actor, String query)
            throws IOException, DatabaseException {
        int limit = parseQueryInt(query, "limit", 50);
        List<AttackLog> logs = facade.getAttackLogService().listRecentLogs(actor.getOrgId(), limit);
        List<Map<String, Object>> rows = new ArrayList<>();
        for (AttackLog log : logs) {
            rows.add(toLogMap(log));
        }
        sendJson(exchange, 200, mapOf("logs", rows));
    }

    private void handleListRules(HttpExchange exchange, User actor)
            throws IOException, DatabaseException {
        List<DetectionRule> rules = facade.getRuleService().listRules(actor.getOrgId());
        if (rules.isEmpty()) {
            facade.getRuleService().loadFromDatabase(actor.getOrgId());
            rules = facade.getRuleService().listRules(actor.getOrgId());
        }
        List<Map<String, Object>> rows = new ArrayList<>();
        for (DetectionRule rule : rules) {
            rows.add(toRuleMap(rule));
        }
        sendJson(exchange, 200, mapOf("rules", rows));
    }

    private void handleAddRule(HttpExchange exchange, User actor)
            throws IOException, UnauthorizedRoleException, InvalidDataException, DatabaseException {
        Map<String, Object> body = readJsonBody(exchange);
        String category = getString(body, "category", "other");
        String pattern = getString(body, "pattern", "");
        int weight = getInt(body, "weight", 50);
        String description = getString(body, "description", "");
        DetectionRule created = facade.getRuleService().addRule(actor, category, pattern, weight, description);
        sendJson(exchange, 201, mapOf("rule", toRuleMap(created)));
    }

    private void handlePatchRule(HttpExchange exchange, User actor, int ruleId)
            throws IOException, UnauthorizedRoleException, EntityNotFoundException, InvalidDataException, DatabaseException {
        Map<String, Object> body = readJsonBody(exchange);
        Boolean active = body.containsKey("is_active") ? getBoolean(body, "is_active") : null;
        Integer weight = body.containsKey("weight") ? getInt(body, "weight", 50) : null;
        DetectionRule updated = facade.getRuleService().updateRule(actor, ruleId, active, weight);
        sendJson(exchange, 200, mapOf("rule", toRuleMap(updated)));
    }

    private void handleDeleteRule(HttpExchange exchange, User actor, int ruleId)
            throws IOException, UnauthorizedRoleException, EntityNotFoundException, DatabaseException {
        facade.getRuleService().deleteRule(actor, ruleId);
        sendJson(exchange, 200, mapOf("ok", true));
    }

    private void handleListBlockedIps(HttpExchange exchange, User actor)
            throws IOException, UnauthorizedRoleException, DatabaseException {
        List<BlockedIp> blocks = facade.getBruteForceService().listBlockedIps(actor);
        List<Map<String, Object>> rows = new ArrayList<>();
        for (BlockedIp block : blocks) {
            rows.add(toBlockedIpMap(block));
        }
        sendJson(exchange, 200, mapOf("blockedIps", rows));
    }

    private void handleBlockIp(HttpExchange exchange, User actor)
            throws IOException, UnauthorizedRoleException, InvalidDataException, DatabaseException {
        Map<String, Object> body = readJsonBody(exchange);
        String ipAddress = getString(body, "ip_address", "");
        String reason = getString(body, "reason", "Manual admin block");
        int durationMinutes = getInt(body, "duration_minutes", 0);
        Long durationMs = durationMinutes > 0 ? durationMinutes * 60_000L : null;
        BlockedIp created = facade.getBruteForceService().manualBlockIp(actor, ipAddress, reason, durationMs);
        sendJson(exchange, 201, mapOf("blockedIp", toBlockedIpMap(created)));
    }

    private void handleUnblockIp(HttpExchange exchange, User actor, int blockId)
            throws IOException, UnauthorizedRoleException, EntityNotFoundException, DatabaseException {
        facade.getBruteForceService().unblockIp(actor, blockId);
        sendJson(exchange, 200, mapOf("ok", true));
    }

    private void handleInspect(HttpExchange exchange, User actor) throws IOException {
        Map<String, Object> body = readJsonBody(exchange);
        String ip = getString(body, "ip_address", "127.0.0.1");
        String method = getString(body, "method", "GET").toUpperCase();
        String path = getString(body, "path", "");
        if (path.trim().isEmpty()) {
            throw new IllegalArgumentException("Request path cannot be empty.");
        }
        String reqBody = getString(body, "body", "");
        String userAgent = getString(body, "user_agent", "threatgate-web/1.0");
        String referer = getString(body, "referer", "");
        String cookie = getString(body, "cookie", "");
        int loginStatus = getInt(body, "login_status", 0);

        InspectionRequest request = new InspectionRequest(
                actor.getOrgId(),
                ip,
                method,
                path,
                reqBody,
                userAgent,
                referer,
                cookie,
                loginStatus
        );
        TrafficPipelineService.WafDecision decision =
                facade.getTrafficPipelineService().processSingleRequest(request);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("blocked", decision.isBlocked());
        response.put("httpStatus", decision.getHttpStatus());
        response.put("category", decision.getCategory());
        response.put("riskScore", decision.getRiskScore());
        response.put("reason", decision.getReason());
        response.put("log", toLogMap(decision.getLog()));
        sendJson(exchange, 200, response);
    }

    private void handleTryMode(HttpExchange exchange, User actor)
            throws IOException, InterruptedException {
        Map<String, Object> body = readJsonBody(exchange);
        int count = getInt(body, "count", TrafficPipelineService.DEFAULT_TRY_MODE_REQUESTS);
        if (isRemoteDatabase()) {
            count = Math.max(40, Math.min(count, 40));
        }
        TrafficPipelineService.TryModeReport report = facade.runTryModeDemo(actor.getOrgId(), count);

        Map<String, Object> response = new LinkedHashMap<>();
        response.put("submittedCount", report.getSubmittedCount());
        response.put("processedCount", report.getProcessedCount());
        response.put("allowedCount", report.getAllowedCount());
        response.put("blockedCount", report.getBlockedCount());
        response.put("elapsedMs", report.getElapsedMs());
        response.put("categoryBreakdown", report.getCategoryBreakdown());
        sendJson(exchange, 200, response);
    }

    private boolean isRemoteDatabase() {
        String url = facade.getDatabaseConfig().getUrl();
        if (url == null || url.trim().isEmpty()) {
            return false;
        }
        String lower = url.toLowerCase();
        return !lower.contains("localhost") && !lower.contains("127.0.0.1");
    }

    private synchronized String issueToken(User user) {
        byte[] nonceBytes = new byte[12];
        RANDOM.nextBytes(nonceBytes);
        String nonce = Base64.getUrlEncoder().withoutPadding().encodeToString(nonceBytes);
        String payload = user.getId() + "|" + user.getOrgId() + "|" + user.getRole() + "|" + user.getEmail() + "|" + nonce;
        String payloadB64 = Base64.getUrlEncoder().withoutPadding()
                .encodeToString(payload.getBytes(StandardCharsets.UTF_8));
        String token = payloadB64 + "." + signPayload(payloadB64);
        activeTokens.put(token, user);
        return token;
    }

    private synchronized User authenticate(HttpExchange exchange) {
        String authHeader = exchange.getRequestHeaders().getFirst("Authorization");
        if (authHeader == null || !authHeader.startsWith("Bearer ")) {
            return null;
        }
        String token = authHeader.substring(7).trim();
        User cached = activeTokens.get(token);
        if (cached != null) {
            return cached;
        }
        User verified = verifySignedToken(token);
        if (verified != null) {
            activeTokens.put(token, verified);
        }
        return verified;
    }

    private String signingSecret() {
        return "threatgate-token-v1:"
                + facade.getDatabaseConfig().getUrl()
                + ":"
                + facade.getDatabaseConfig().getPassword();
    }

    private byte[] signPayloadBytes(String payloadB64) {
        try {
            MessageDigest digest = MessageDigest.getInstance("SHA-256");
            byte[] input = (signingSecret() + ":" + payloadB64).getBytes(StandardCharsets.UTF_8);
            return digest.digest(input);
        } catch (NoSuchAlgorithmException e) {
            throw new IllegalStateException("SHA-256 unavailable", e);
        }
    }

    private String signPayload(String payloadB64) {
        return Base64.getUrlEncoder().withoutPadding().encodeToString(signPayloadBytes(payloadB64));
    }

    private User verifySignedToken(String token) {
        if (token == null) {
            return null;
        }
        int dot = token.indexOf('.');
        if (dot <= 0 || dot >= token.length() - 1) {
            return null;
        }
        String payloadB64 = token.substring(0, dot);
        String providedSigB64 = token.substring(dot + 1);
        byte[] expectedSig = signPayloadBytes(payloadB64);
        byte[] providedSig;
        try {
            providedSig = Base64.getUrlDecoder().decode(providedSigB64);
        } catch (IllegalArgumentException e) {
            return null;
        }
        if (!MessageDigest.isEqual(expectedSig, providedSig)) {
            return null;
        }
        try {
            String raw = new String(Base64.getUrlDecoder().decode(payloadB64), StandardCharsets.UTF_8);
            String[] parts = raw.split("\\|", -1);
            if (parts.length != 5) {
                return null;
            }
            int id = Integer.parseInt(parts[0]);
            int orgId = Integer.parseInt(parts[1]);
            String role = parts[2];
            String email = parts[3];
            if (id <= 0 || orgId <= 0 || email.isEmpty()
                    || (!"admin".equals(role) && !"viewer".equals(role))) {
                return null;
            }
            return new User(id, orgId, email, "", role, null);
        } catch (IllegalArgumentException e) {
            return null;
        }
    }

    private Map<String, Object> toUserMap(User user) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("id", user.getId());
        map.put("org_id", user.getOrgId());
        map.put("email", user.getEmail());
        map.put("role", user.getRole());
        return map;
    }

    private Map<String, Object> toRuleMap(DetectionRule rule) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("id", rule.getId());
        map.put("org_id", rule.getOrgId());
        map.put("category", rule.getCategory());
        map.put("pattern", rule.getPattern());
        map.put("weight", rule.getWeight());
        map.put("is_active", rule.isActive());
        map.put("description", rule.getDescription());
        map.put("created_at", formatTimestamp(rule.getCreatedAt()));
        return map;
    }

    private Map<String, Object> toLogMap(AttackLog log) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("id", log.getId());
        map.put("org_id", log.getOrgId());
        map.put("ip_address", log.getIpAddress());
        map.put("method", log.getMethod());
        map.put("path", log.getPath());
        map.put("category", log.getCategory());
        map.put("risk_score", log.getRiskScore());
        map.put("action", log.getAction());
        map.put("matched_rule_id", log.getMatchedRuleId());
        map.put("user_agent", log.getUserAgent());
        map.put("created_at", formatTimestamp(log.getCreatedAt()));
        return map;
    }

    private Map<String, Object> toBlockedIpMap(BlockedIp block) {
        Map<String, Object> map = new LinkedHashMap<>();
        map.put("id", block.getId());
        map.put("org_id", block.getOrgId());
        map.put("ip_address", block.getIpAddress());
        map.put("reason", block.getReason());
        map.put("blocked_at", formatTimestamp(block.getBlockedAt()));
        map.put("expires_at", formatTimestamp(block.getExpiresAt()));
        return map;
    }

    private String formatTimestamp(Timestamp timestamp) {
        return timestamp != null ? Instant.ofEpochMilli(timestamp.getTime()).toString() : null;
    }

    private Map<String, Object> readJsonBody(HttpExchange exchange) throws IOException {
        try (InputStream input = exchange.getRequestBody();
             ByteArrayOutputStream buffer = new ByteArrayOutputStream()) {
            byte[] chunk = new byte[4096];
            int read;
            while ((read = input.read(chunk)) != -1) {
                buffer.write(chunk, 0, read);
            }
            String text = buffer.toString(StandardCharsets.UTF_8);
            return JsonCodec.parseObject(text);
        }
    }

    private void addCorsHeaders(Headers headers) {
        headers.set("Access-Control-Allow-Origin", "*");
        headers.set("Access-Control-Allow-Methods", "GET, POST, PATCH, DELETE, OPTIONS");
        headers.set("Access-Control-Allow-Headers", "Content-Type, Authorization");
    }

    private void sendError(HttpExchange exchange, int status, String message) throws IOException {
        sendJson(exchange, status, mapOf("error", message != null ? message : "Error"));
    }

    private void sendJson(HttpExchange exchange, int status, Object payload) throws IOException {
        byte[] bytes = JsonCodec.stringify(payload).getBytes(StandardCharsets.UTF_8);
        exchange.getResponseHeaders().set("Content-Type", "application/json; charset=utf-8");
        exchange.sendResponseHeaders(status, bytes.length);
        try (OutputStream output = exchange.getResponseBody()) {
            output.write(bytes);
        }
        exchange.close();
    }

    private int extractTrailingId(String path, String prefix) {
        String raw = path.substring(prefix.length()).trim();
        return Integer.parseInt(raw);
    }

    private int parseQueryInt(String query, String key, int defaultValue) {
        if (query == null || query.isEmpty()) {
            return defaultValue;
        }
        String[] pairs = query.split("&");
        for (String pair : pairs) {
            int idx = pair.indexOf('=');
            if (idx > 0) {
                String name = URLDecoder.decode(pair.substring(0, idx), StandardCharsets.UTF_8);
                if (key.equals(name)) {
                    try {
                        return Integer.parseInt(URLDecoder.decode(pair.substring(idx + 1), StandardCharsets.UTF_8));
                    } catch (NumberFormatException ignored) {
                        return defaultValue;
                    }
                }
            }
        }
        return defaultValue;
    }

    private String getString(Map<String, Object> map, String key, String defaultValue) {
        Object val = map.get(key);
        return val != null ? String.valueOf(val) : defaultValue;
    }

    private int getInt(Map<String, Object> map, String key, int defaultValue) {
        Object val = map.get(key);
        if (val instanceof Number num) {
            return num.intValue();
        }
        if (val != null) {
            try {
                return Integer.parseInt(String.valueOf(val).trim());
            } catch (NumberFormatException ignored) {
            }
        }
        return defaultValue;
    }

    private Boolean getBoolean(Map<String, Object> map, String key) {
        Object val = map.get(key);
        if (val instanceof Boolean bool) {
            return bool;
        }
        return val != null ? Boolean.parseBoolean(String.valueOf(val)) : null;
    }

    private Map<String, Object> mapOf(Object... entries) {
        Map<String, Object> map = new LinkedHashMap<>();
        for (int i = 0; i + 1 < entries.length; i += 2) {
            map.put(String.valueOf(entries[i]), entries[i + 1]);
        }
        return map;
    }

    private static int resolvePort(String[] args) {
        if (args != null && args.length > 0) {
            try {
                return Integer.parseInt(args[0]);
            } catch (NumberFormatException ignored) {
            }
        }
        String envPort = System.getenv("PORT");
        if (envPort != null && !envPort.trim().isEmpty()) {
            try {
                return Integer.parseInt(envPort.trim());
            } catch (NumberFormatException ignored) {
            }
        }
        return DEFAULT_PORT;
    }

    private static String resolveBackendBaseDir() {
        File nestedExample = new File("backend" + File.separator + "db.properties.example");
        File nestedSrc = new File("backend" + File.separator + "src");
        if (nestedExample.exists() || nestedSrc.exists()) {
            return "backend";
        }
        return ".";
    }
}
