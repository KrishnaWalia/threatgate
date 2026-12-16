package com.threatgate.db;

import com.threatgate.db.DatabaseManager.DatabaseConnection;
import com.threatgate.exception.ThreatGateException.DatabaseException;
import com.threatgate.model.Models.DetectionRule;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.LinkedHashMap;
import java.util.LinkedHashSet;
import java.util.List;
import java.util.Map;
import java.util.Set;

/**
 * Schema DDL creation, default OWASP CRS seeding, and live MySQL SHOW TABLES inspection.
 */
public class SchemaInitializer {
    private static final List<String> CANONICAL_TABLES = List.of(
            "orgs", "users", "rules", "attack_logs", "blocked_ips"
    );

    private static final String CREATE_ORGS_SQL =
            "CREATE TABLE IF NOT EXISTS orgs ("
                    + "id INT AUTO_INCREMENT PRIMARY KEY, "
                    + "name VARCHAR(120) NOT NULL, "
                    + "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP"
                    + ")";

    private static final String CREATE_USERS_SQL =
            "CREATE TABLE IF NOT EXISTS users ("
                    + "id INT AUTO_INCREMENT PRIMARY KEY, "
                    + "org_id INT NOT NULL, "
                    + "email VARCHAR(190) NOT NULL UNIQUE, "
                    + "password_hash VARCHAR(100) NOT NULL, "
                    + "role VARCHAR(20) NOT NULL DEFAULT 'viewer' CHECK (role IN ('admin', 'viewer')), "
                    + "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                    + "CONSTRAINT fk_users_org FOREIGN KEY (org_id) REFERENCES orgs(id) ON DELETE CASCADE"
                    + ")";

    private static final String CREATE_RULES_SQL =
            "CREATE TABLE IF NOT EXISTS rules ("
                    + "id INT AUTO_INCREMENT PRIMARY KEY, "
                    + "org_id INT NOT NULL, "
                    + "category VARCHAR(32) NOT NULL CHECK (category IN ('sqli', 'xss', 'path_traversal', 'other')), "
                    + "pattern TEXT NOT NULL, "
                    + "weight INT NOT NULL DEFAULT 10, "
                    + "is_active BOOLEAN NOT NULL DEFAULT TRUE, "
                    + "description VARCHAR(255), "
                    + "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                    + "CONSTRAINT fk_rules_org FOREIGN KEY (org_id) REFERENCES orgs(id) ON DELETE CASCADE"
                    + ")";

    private static final String CREATE_ATTACK_LOGS_SQL =
            "CREATE TABLE IF NOT EXISTS attack_logs ("
                    + "id BIGINT AUTO_INCREMENT PRIMARY KEY, "
                    + "org_id INT NOT NULL, "
                    + "ip_address VARCHAR(45) NOT NULL, "
                    + "method VARCHAR(10) NOT NULL, "
                    + "path VARCHAR(2048) NOT NULL, "
                    + "category VARCHAR(32) NOT NULL CHECK (category IN ('sqli', 'xss', 'path_traversal', 'brute_force', 'none')), "
                    + "risk_score INT NOT NULL DEFAULT 0, "
                    + "action VARCHAR(16) NOT NULL CHECK (action IN ('allowed', 'blocked')), "
                    + "matched_rule_id INT NULL, "
                    + "user_agent VARCHAR(512), "
                    + "request_body VARCHAR(1024) NULL, "
                    + "created_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                    + "CONSTRAINT fk_logs_org FOREIGN KEY (org_id) REFERENCES orgs(id) ON DELETE CASCADE, "
                    + "CONSTRAINT fk_logs_rule FOREIGN KEY (matched_rule_id) REFERENCES rules(id) ON DELETE SET NULL"
                    + ")";

    private static final String CREATE_BLOCKED_IPS_SQL =
            "CREATE TABLE IF NOT EXISTS blocked_ips ("
                    + "id INT AUTO_INCREMENT PRIMARY KEY, "
                    + "org_id INT NOT NULL, "
                    + "ip_address VARCHAR(45) NOT NULL, "
                    + "reason VARCHAR(255), "
                    + "blocked_at TIMESTAMP NOT NULL DEFAULT CURRENT_TIMESTAMP, "
                    + "expires_at TIMESTAMP NULL, "
                    + "CONSTRAINT fk_blocked_org FOREIGN KEY (org_id) REFERENCES orgs(id) ON DELETE CASCADE, "
                    + "CONSTRAINT uniq_org_ip UNIQUE (org_id, ip_address)"
                    + ")";

    private final DatabaseConnection databaseConnection;

    public SchemaInitializer(DatabaseConnection databaseConnection) {
        this.databaseConnection = databaseConnection;
    }

    public void initializeTables() throws DatabaseException {
        databaseConnection.ensureDatabaseExists();
        try (Connection connection = databaseConnection.getConnection();
             Statement statement = connection.createStatement()) {
            statement.executeUpdate(CREATE_ORGS_SQL);
            statement.executeUpdate(CREATE_USERS_SQL);
            statement.executeUpdate(CREATE_RULES_SQL);
            statement.executeUpdate(CREATE_ATTACK_LOGS_SQL);
            statement.executeUpdate(CREATE_BLOCKED_IPS_SQL);
            ensureAttackLogsRequestBodyColumn(connection, statement);
        } catch (SQLException e) {
            throw new DatabaseException("Failed to initialize database schema: " + e.getMessage(), e);
        }
    }

    private void ensureAttackLogsRequestBodyColumn(Connection connection, Statement statement) throws SQLException {
        boolean hasColumn = false;
        try (ResultSet rs = connection.getMetaData().getColumns(connection.getCatalog(), null, "attack_logs", null)) {
            while (rs.next()) {
                String col = rs.getString("COLUMN_NAME");
                if ("request_body".equalsIgnoreCase(col)) {
                    hasColumn = true;
                    break;
                }
            }
        }
        if (!hasColumn) {
            statement.executeUpdate("ALTER TABLE attack_logs ADD COLUMN request_body VARCHAR(1024) NULL AFTER user_agent");
        }
    }

    public int seedDefaultsIfEmpty(
            List<DetectionRule> defaultRules,
            String adminEmail,
            String adminHash,
            String viewerEmail,
            String viewerHash) throws DatabaseException {
        try (Connection connection = databaseConnection.getConnection()) {
            int orgId = ensureDefaultOrg(connection);
            ensureDefaultUsers(connection, orgId, adminEmail, adminHash, viewerEmail, viewerHash);
            ensureDefaultRules(connection, orgId, defaultRules);
            refreshDefaultRulePatterns(connection, orgId, defaultRules);
            return orgId;
        } catch (SQLException e) {
            throw new DatabaseException("Failed to seed database defaults: " + e.getMessage(), e);
        }
    }

    /**
     * Queries live MySQL SHOW TABLES and returns each validated table mapped to its exact row count.
     */
    public Map<String, Long> countAllTables() throws DatabaseException {
        Map<String, Long> counts = new LinkedHashMap<>();
        try (Connection connection = databaseConnection.getConnection();
             Statement statement = connection.createStatement()) {
            Set<String> discovered = new LinkedHashSet<>();
            try (ResultSet showRs = statement.executeQuery("SHOW TABLES")) {
                while (showRs.next()) {
                    String tableName = showRs.getString(1);
                    if (tableName != null && tableName.matches("^[a-zA-Z0-9_]+$")) {
                        discovered.add(tableName.toLowerCase());
                    }
                }
            }
            Set<String> orderedTables = new LinkedHashSet<>();
            for (String canonical : CANONICAL_TABLES) {
                if (discovered.isEmpty() || discovered.contains(canonical)) {
                    orderedTables.add(canonical);
                }
            }
            orderedTables.addAll(discovered);

            for (String table : orderedTables) {
                if (!table.matches("^[a-zA-Z0-9_]+$")) {
                    continue;
                }
                try (ResultSet countRs = statement.executeQuery("SELECT COUNT(*) FROM `" + table + "`")) {
                    counts.put(table, countRs.next() ? countRs.getLong(1) : 0L);
                }
            }
            return counts;
        } catch (SQLException e) {
            throw new DatabaseException("Failed to inspect database tables: " + e.getMessage(), e);
        }
    }

    private int ensureDefaultOrg(Connection connection) throws SQLException {
        String selectSql = "SELECT id FROM orgs ORDER BY id ASC LIMIT 1";
        try (Statement statement = connection.createStatement();
             ResultSet resultSet = statement.executeQuery(selectSql)) {
            if (resultSet.next()) {
                return resultSet.getInt("id");
            }
        }
        String insertSql = "INSERT INTO orgs (name) VALUES (?)";
        try (PreparedStatement statement = connection.prepareStatement(insertSql, Statement.RETURN_GENERATED_KEYS)) {
            statement.setString(1, "Demo Org");
            statement.executeUpdate();
            try (ResultSet keys = statement.getGeneratedKeys()) {
                if (keys.next()) {
                    return keys.getInt(1);
                }
            }
        }
        return 1;
    }

    private void ensureDefaultUsers(
            Connection connection,
            int orgId,
            String adminEmail,
            String adminHash,
            String viewerEmail,
            String viewerHash) throws SQLException {
        if (countRowsForOrg(connection, "SELECT COUNT(*) FROM users WHERE org_id = ?", orgId) > 0) {
            return;
        }
        String insertSql = "INSERT INTO users (org_id, email, password_hash, role) VALUES (?, ?, ?, ?)";
        try (PreparedStatement statement = connection.prepareStatement(insertSql)) {
            statement.setInt(1, orgId);
            statement.setString(2, adminEmail);
            statement.setString(3, adminHash);
            statement.setString(4, "admin");
            statement.executeUpdate();

            statement.setInt(1, orgId);
            statement.setString(2, viewerEmail);
            statement.setString(3, viewerHash);
            statement.setString(4, "viewer");
            statement.executeUpdate();
        }
    }

    private void ensureDefaultRules(
            Connection connection,
            int orgId,
            List<DetectionRule> defaultRules) throws SQLException {
        if (defaultRules == null || defaultRules.isEmpty()) {
            return;
        }
        if (countRowsForOrg(connection, "SELECT COUNT(*) FROM rules WHERE org_id = ?", orgId) > 0) {
            return;
        }
        String insertSql = "INSERT INTO rules (org_id, category, pattern, weight, is_active, description) VALUES (?, ?, ?, ?, ?, ?)";
        try (PreparedStatement statement = connection.prepareStatement(insertSql)) {
            for (DetectionRule rule : defaultRules) {
                statement.setInt(1, orgId);
                statement.setString(2, rule.getCategory());
                statement.setString(3, rule.getPattern());
                statement.setInt(4, rule.getWeight());
                statement.setBoolean(5, rule.isActive());
                statement.setString(6, rule.getDescription());
                statement.executeUpdate();
            }
        }
    }

    private void refreshDefaultRulePatterns(
            Connection connection,
            int orgId,
            List<DetectionRule> defaultRules) throws SQLException {
        if (defaultRules == null || defaultRules.isEmpty()) {
            return;
        }
        String upgradeLegacySql = "UPDATE rules SET pattern = ?, description = ? "
                + "WHERE org_id = ? AND id = ? AND (description IS NULL OR description NOT LIKE '[CRS %')";
        String updatePatternSql = "UPDATE rules SET pattern = ? WHERE org_id = ? AND description = ? AND pattern <> ?";
        String existsSql = "SELECT COUNT(*) FROM rules WHERE org_id = ? AND (description = ? OR pattern = ?)";
        String insertSql = "INSERT INTO rules (org_id, category, pattern, weight, is_active, description) VALUES (?, ?, ?, ?, ?, ?)";

        try (PreparedStatement upgradeStmt = connection.prepareStatement(upgradeLegacySql);
             PreparedStatement updateStmt = connection.prepareStatement(updatePatternSql);
             PreparedStatement existsStmt = connection.prepareStatement(existsSql);
             PreparedStatement insertStmt = connection.prepareStatement(insertSql)) {
            for (DetectionRule rule : defaultRules) {
                if (rule.getId() <= 22) {
                    upgradeStmt.setString(1, rule.getPattern());
                    upgradeStmt.setString(2, rule.getDescription());
                    upgradeStmt.setInt(3, orgId);
                    upgradeStmt.setInt(4, rule.getId());
                    upgradeStmt.executeUpdate();
                }

                updateStmt.setString(1, rule.getPattern());
                updateStmt.setInt(2, orgId);
                updateStmt.setString(3, rule.getDescription());
                updateStmt.setString(4, rule.getPattern());
                updateStmt.executeUpdate();

                existsStmt.setInt(1, orgId);
                existsStmt.setString(2, rule.getDescription());
                existsStmt.setString(3, rule.getPattern());
                boolean exists = false;
                try (ResultSet rs = existsStmt.executeQuery()) {
                    if (rs.next()) {
                        exists = rs.getLong(1) > 0;
                    }
                }
                if (!exists) {
                    insertStmt.setInt(1, orgId);
                    insertStmt.setString(2, rule.getCategory());
                    insertStmt.setString(3, rule.getPattern());
                    insertStmt.setInt(4, rule.getWeight());
                    insertStmt.setBoolean(5, rule.isActive());
                    insertStmt.setString(6, rule.getDescription());
                    insertStmt.executeUpdate();
                }
            }
        }
    }

    private long countRowsForOrg(Connection connection, String sql, int orgId) throws SQLException {
        try (PreparedStatement statement = connection.prepareStatement(sql)) {
            statement.setInt(1, orgId);
            try (ResultSet resultSet = statement.executeQuery()) {
                if (resultSet.next()) {
                    return resultSet.getLong(1);
                }
            }
        }
        return 0L;
    }
}
