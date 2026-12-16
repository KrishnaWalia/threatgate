package com.threatgate.service;

import com.threatgate.db.DatabaseManager.DatabaseConfig;
import com.threatgate.db.DatabaseManager.DatabaseConnection;
import com.threatgate.db.SchemaInitializer;
import com.threatgate.db.ThreatGateDao.AttackLogDao;
import com.threatgate.db.ThreatGateDao.BlockedIpDao;
import com.threatgate.db.ThreatGateDao.OrgDao;
import com.threatgate.db.ThreatGateDao.RuleDao;
import com.threatgate.db.ThreatGateDao.UserDao;
import com.threatgate.exception.ThreatGateException.DatabaseException;
import com.threatgate.service.AuthService.PasswordUtil;
import com.threatgate.service.TrafficPipelineService.AttackLogService;
import com.threatgate.service.TrafficPipelineService.DashboardService;
import java.io.IOException;
import java.util.Map;

/**
 * Unified backend facade wiring JDBC DAOs, OWASP CRS engine, concurrency pipeline, and File I/O.
 */
public final class ThreatGateFacade {
    private static final long DEFAULT_SWEEPER_INTERVAL_MS = 30_000L;

    private final String dataDirectory;
    private final String configFilePath;
    private final DatabaseConfig databaseConfig;
    private final DatabaseConnection databaseConnection;
    private final SchemaInitializer schemaInitializer;
    private final OrgDao orgDao;
    private final RuleDao ruleDao;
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
        this.orgDao = new OrgDao(databaseConnection);
        this.ruleDao = new RuleDao(databaseConnection);
        this.filePersistenceService = new FilePersistenceService();
        this.activeOrgId = databaseConfig.getWafOrgId();

        UserDao userDao = new UserDao(databaseConnection);
        AttackLogDao attackLogDao = new AttackLogDao(databaseConnection);
        BlockedIpDao blockedIpDao = new BlockedIpDao(databaseConnection);

        this.authService = new AuthService(userDao);
        this.ruleService = new RuleService(ruleDao, authService);
        this.detectionEngine = new DetectionEngine(databaseConfig.getBlockThreshold());
        this.bruteForceService = new BruteForceService(
                blockedIpDao,
                authService,
                databaseConfig.getLoginFailMax(),
                databaseConfig.getLoginFailWindowMs(),
                databaseConfig.getRateLimitMax(),
                databaseConfig.getRateLimitWindowMs(),
                databaseConfig.getAttackStrikeMax(),
                databaseConfig.getAttackStrikeWindowMs(),
                databaseConfig.getBlockDurationMs()
        );
        this.attackLogService = new AttackLogService(attackLogDao);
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

    public TrafficPipelineService.TryModeReport runTryModeDemo(int orgId, int totalRequests)
            throws InterruptedException {
        return trafficPipelineService.runTryModeDemo(orgId, totalRequests);
    }

    public Map<String, Long> getDatabaseTableCounts() throws DatabaseException {
        return schemaInitializer.countAllTables();
    }

    public void shutdown() {
        trafficPipelineService.stopExpirySweeper();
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

    public SchemaInitializer getSchemaInitializer() {
        return schemaInitializer;
    }

    public OrgDao getOrgDao() {
        return orgDao;
    }

    public RuleDao getRuleDao() {
        return ruleDao;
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
