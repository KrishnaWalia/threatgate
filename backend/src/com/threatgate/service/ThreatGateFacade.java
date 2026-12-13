package com.threatgate.service;

import com.threatgate.db.AttackLogJdbcDao;
import com.threatgate.db.BlockedIpJdbcDao;
import com.threatgate.db.DatabaseConfig;
import com.threatgate.db.DatabaseConnection;
import com.threatgate.db.OrgJdbcDao;
import com.threatgate.db.RuleJdbcDao;
import com.threatgate.db.SchemaInitializer;
import com.threatgate.db.UserJdbcDao;
import com.threatgate.exception.DatabaseException;
import com.threatgate.exception.InvalidDataException;
import com.threatgate.exception.UnauthorizedRoleException;
import com.threatgate.model.AttackLog;
import com.threatgate.model.BlockedIp;
import com.threatgate.model.DetectionRule;
import com.threatgate.model.Organization;
import com.threatgate.model.User;
import java.io.File;
import java.io.IOException;
import java.util.List;
import java.util.Map;

public final class ThreatGateFacade {
    private static final long DEFAULT_SWEEPER_INTERVAL_MS = 30_000L;

    private final String dataDirectory;
    private final String configFilePath;
    private final DatabaseConfig databaseConfig;
    private final DatabaseConnection databaseConnection;
    private final SchemaInitializer schemaInitializer;
    private final OrgJdbcDao orgJdbcDao;
    private final RuleJdbcDao ruleJdbcDao;
    private final FilePersistenceService filePersistenceService;

    private final AuthService authService;
    private final RuleService ruleService;
    private final DetectionEngine detectionEngine;
    private final BruteForceService bruteForceService;
    private final AttackLogService attackLogService;
    private final DashboardService dashboardService;
    private final TrafficPipelineService trafficPipelineService;

    private boolean databaseActive;
    private int activeOrgId;

    public ThreatGateFacade(String dataDirectory, String configFilePath, String exampleConfigPath) {
        this(dataDirectory, configFilePath, exampleConfigPath, DEFAULT_SWEEPER_INTERVAL_MS);
    }

    public ThreatGateFacade(
            String dataDirectory,
            String configFilePath,
            String exampleConfigPath,
            long sweeperIntervalMs) {
        this.dataDirectory = dataDirectory;
        this.configFilePath = configFilePath;
        this.databaseConfig = DatabaseConfig.load(configFilePath, exampleConfigPath);
        this.databaseConnection = new DatabaseConnection(databaseConfig);
        this.schemaInitializer = new SchemaInitializer(databaseConnection);
        this.orgJdbcDao = new OrgJdbcDao(databaseConnection);
        this.ruleJdbcDao = new RuleJdbcDao(databaseConnection);
        this.filePersistenceService = new FilePersistenceService();
        this.activeOrgId = databaseConfig.getWafOrgId();

        UserJdbcDao userJdbcDao = new UserJdbcDao(databaseConnection);
        AttackLogJdbcDao attackLogJdbcDao = new AttackLogJdbcDao(databaseConnection);
        BlockedIpJdbcDao blockedIpJdbcDao = new BlockedIpJdbcDao(databaseConnection);

        this.authService = new AuthService(userJdbcDao);
        this.ruleService = new RuleService(ruleJdbcDao, authService);
        this.detectionEngine = new DetectionEngine(databaseConfig.getBlockThreshold());
        this.bruteForceService = new BruteForceService(
                blockedIpJdbcDao,
                authService,
                databaseConfig.getLoginFailMax(),
                databaseConfig.getLoginFailWindowMs(),
                databaseConfig.getRateLimitMax(),
                databaseConfig.getRateLimitWindowMs(),
                databaseConfig.getAttackStrikeMax(),
                databaseConfig.getAttackStrikeWindowMs(),
                databaseConfig.getBlockDurationMs()
        );
        this.attackLogService = new AttackLogService(attackLogJdbcDao);
        this.dashboardService = new DashboardService(attackLogService, bruteForceService);
        this.trafficPipelineService = new TrafficPipelineService(
                detectionEngine,
                ruleService,
                bruteForceService,
                attackLogService
        );

        tryActivateDatabase();
        if (sweeperIntervalMs > 0) {
            this.trafficPipelineService.startExpirySweeper(sweeperIntervalMs);
        }
    }

    private boolean tryActivateDatabase() {
        if (!databaseConnection.testConnection()) {
            return false;
        }
        try {
            schemaInitializer.initializeTables();
            String adminHash = PasswordUtil.hashPassword(AuthService.DEFAULT_ADMIN_PASSWORD);
            String viewerHash = PasswordUtil.hashPassword(AuthService.DEFAULT_VIEWER_PASSWORD);
            int seededOrgId = schemaInitializer.seedDefaultsIfEmpty(
                    RuleService.createDefaultRules(activeOrgId),
                    AuthService.DEFAULT_ADMIN_EMAIL,
                    adminHash,
                    AuthService.DEFAULT_VIEWER_EMAIL,
                    viewerHash
            );
            this.activeOrgId = seededOrgId;
            this.databaseActive = true;
            ruleService.loadFromDatabase(activeOrgId);
            return true;
        } catch (DatabaseException e) {
            this.databaseActive = false;
            return false;
        }
    }

    public boolean reconnectDatabase(
            String host,
            int port,
            String databaseName,
            String user,
            String password,
            boolean saveProperties) throws DatabaseException {
        String safeDb = databaseName != null && !databaseName.trim().isEmpty() ? databaseName.trim() : "threatgate";
        String safeHost = host != null && !host.trim().isEmpty() ? host.trim() : "localhost";
        int safePort = port > 0 ? port : 3306;
        String params = "?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC";
        databaseConfig.setDriver("com.mysql.cj.jdbc.Driver");
        databaseConfig.setDatabaseName(safeDb);
        databaseConfig.setServerUrl("jdbc:mysql://" + safeHost + ":" + safePort + "/" + params);
        databaseConfig.setUrl("jdbc:mysql://" + safeHost + ":" + safePort + "/" + safeDb + params);
        databaseConfig.setUser(user != null && !user.trim().isEmpty() ? user.trim() : "root");
        databaseConfig.setPassword(password != null ? password : "");

        if (!tryActivateDatabase()) {
            throw new DatabaseException("Could not connect to MySQL JDBC: " + databaseConnection.getLastError());
        }
        if (saveProperties && configFilePath != null) {
            try {
                databaseConfig.saveToFile(configFilePath);
            } catch (IOException e) {
                throw new DatabaseException("Connected to MySQL, but failed saving db.properties: " + e.getMessage(), e);
            }
        }
        return true;
    }

    public void reinitializeSchema() throws DatabaseException {
        if (!databaseActive) {
            throw new DatabaseException("Database connection is not active.");
        }
        schemaInitializer.initializeTables();
        String adminHash = PasswordUtil.hashPassword(AuthService.DEFAULT_ADMIN_PASSWORD);
        String viewerHash = PasswordUtil.hashPassword(AuthService.DEFAULT_VIEWER_PASSWORD);
        this.activeOrgId = schemaInitializer.seedDefaultsIfEmpty(
                RuleService.createDefaultRules(activeOrgId),
                AuthService.DEFAULT_ADMIN_EMAIL,
                adminHash,
                AuthService.DEFAULT_VIEWER_EMAIL,
                viewerHash
        );
        ruleService.loadFromDatabase(activeOrgId);
    }

    public Map<String, Long> getDatabaseTableCounts() throws DatabaseException {
        return schemaInitializer.countAllTables();
    }

    public List<Organization> extractAllOrganizations() throws DatabaseException {
        return orgJdbcDao.findAll();
    }

    public List<User> extractAllUsers(User actor) throws UnauthorizedRoleException, DatabaseException {
        return authService.listUsers(actor);
    }

    public List<DetectionRule> extractAllRules(int orgId) throws DatabaseException {
        return ruleJdbcDao.findAllByOrg(orgId);
    }

    public List<AttackLog> extractAllAttackLogs(int orgId) throws DatabaseException {
        return attackLogService.listAllLogs(orgId);
    }

    public List<BlockedIp> extractActiveBlockedIps(User actor) throws UnauthorizedRoleException, DatabaseException {
        return bruteForceService.listBlockedIps(actor);
    }

    public TrafficPipelineService.TryModeReport runTryModeDemo(int orgId, int totalRequests)
            throws InterruptedException {
        return trafficPipelineService.runTryModeDemo(orgId, totalRequests);
    }

    public void exportEntireDatabaseToCsv(int orgId, User actor)
            throws UnauthorizedRoleException, DatabaseException, IOException {
        authService.requireRole(actor, "admin");
        filePersistenceService.exportUsersToCsv(extractAllUsers(actor), getUsersCsvPath());
        filePersistenceService.exportRulesToCsv(extractAllRules(orgId), getRulesCsvPath());
        filePersistenceService.exportAttackLogsToCsv(extractAllAttackLogs(orgId), getAttackLogsCsvPath());
        filePersistenceService.exportBlockedIpsToCsv(extractActiveBlockedIps(actor), getBlockedIpsCsvPath());
    }

    public ImportSummary importRulesFromCsv(User actor, String filePath)
            throws UnauthorizedRoleException, DatabaseException, IOException {
        authService.requireRole(actor, "admin");
        if (!new File(filePath).isFile()) {
            throw new IOException("CSV file not found: " + filePath);
        }
        List<DetectionRule> parsed = filePersistenceService.importRulesFromCsv(filePath).getItems();
        return addImportedRules(actor, parsed);
    }

    public ImportSummary importTokenizedRules(User actor, String filePath)
            throws UnauthorizedRoleException, DatabaseException, IOException {
        authService.requireRole(actor, "admin");
        List<DetectionRule> parsed = filePersistenceService
                .parseTokenizedRulesFile(actor.getOrgId(), filePath).getRules();
        return addImportedRules(actor, parsed);
    }

    private ImportSummary addImportedRules(User actor, List<DetectionRule> candidates) throws DatabaseException {
        int added = 0;
        int skipped = 0;
        List<DetectionRule> existing = ruleService.listRules(actor.getOrgId());
        for (DetectionRule candidate : candidates) {
            boolean duplicate = existing.stream()
                    .anyMatch(rule -> rule.getPattern().equals(candidate.getPattern()));
            if (duplicate) {
                skipped++;
                continue;
            }
            try {
                DetectionRule saved = ruleService.addRule(
                        actor,
                        candidate.getCategory(),
                        candidate.getPattern(),
                        candidate.getWeight(),
                        candidate.getDescription());
                existing.add(saved);
                added++;
            } catch (InvalidDataException | UnauthorizedRoleException e) {
                skipped++;
            }
        }
        return new ImportSummary(added, skipped);
    }

    public void writeAuditSnapshot(User actor, String filePath)
            throws UnauthorizedRoleException, DatabaseException, IOException {
        authService.requireRole(actor, "admin");
        filePersistenceService.writeBinaryAuditSnapshot(
                dashboardService.getStats(actor.getOrgId()),
                attackLogService.listRecentLogs(actor.getOrgId(), 500),
                filePath);
    }

    public FilePersistenceService.AuditSnapshotSummary readAuditSnapshot(String filePath) throws IOException {
        return filePersistenceService.readBinaryAuditSnapshot(filePath);
    }

    public long copyFile(User actor, String sourcePath, String destinationPath)
            throws UnauthorizedRoleException, IOException {
        authService.requireRole(actor, "admin");
        return filePersistenceService.copyFileByteByByte(sourcePath, destinationPath);
    }

    public String getAuditSnapshotPath() {
        return dataDirectory + File.separator + "audit_snapshot.bin";
    }

    public String getTokenizedRulesPath() {
        return dataDirectory + File.separator + "sample_rules_tokens.txt";
    }

    public static final class ImportSummary {
        private final int added;
        private final int skipped;

        public ImportSummary(int added, int skipped) {
            this.added = added;
            this.skipped = skipped;
        }

        public int getAdded() {
            return added;
        }

        public int getSkipped() {
            return skipped;
        }
    }

    public void shutdown() {
        trafficPipelineService.stopLiveSimulation();
        trafficPipelineService.stopExpirySweeper();
    }

    public String getUsersCsvPath() {
        return dataDirectory + File.separator + "users_data.csv";
    }

    public String getRulesCsvPath() {
        return dataDirectory + File.separator + "rules_data.csv";
    }

    public String getAttackLogsCsvPath() {
        return dataDirectory + File.separator + "attack_logs_data.csv";
    }

    public String getBlockedIpsCsvPath() {
        return dataDirectory + File.separator + "blocked_ips_data.csv";
    }

    public String getDataDirectory() {
        return dataDirectory;
    }

    public DatabaseConfig getDatabaseConfig() {
        return databaseConfig;
    }

    public DatabaseConnection getDatabaseConnection() {
        return databaseConnection;
    }

    public OrgJdbcDao getOrgJdbcDao() {
        return orgJdbcDao;
    }

    public FilePersistenceService getFilePersistenceService() {
        return filePersistenceService;
    }

    public AuthService getAuthService() {
        return authService;
    }

    public RuleService getRuleService() {
        return ruleService;
    }

    public DetectionEngine getDetectionEngine() {
        return detectionEngine;
    }

    public BruteForceService getBruteForceService() {
        return bruteForceService;
    }

    public AttackLogService getAttackLogService() {
        return attackLogService;
    }

    public DashboardService getDashboardService() {
        return dashboardService;
    }

    public TrafficPipelineService getTrafficPipelineService() {
        return trafficPipelineService;
    }

    public boolean isDatabaseActive() {
        return databaseActive;
    }

    public int getActiveOrgId() {
        return activeOrgId;
    }
}
