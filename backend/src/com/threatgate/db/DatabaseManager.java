package com.threatgate.db;

import com.threatgate.exception.ThreatGateException.DatabaseException;
import java.io.File;
import java.io.FileInputStream;
import java.io.FileOutputStream;
import java.io.IOException;
import java.sql.Connection;
import java.sql.DriverManager;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.util.ArrayList;
import java.util.List;
import java.util.Optional;
import java.util.Properties;

/**
 * Consolidated JDBC configuration, DriverManager connection management, and parameterized query helper.
 */
public final class DatabaseManager {
    private DatabaseManager() {
    }

    @FunctionalInterface
    public interface RowMapper<T> {
        T mapRow(ResultSet resultSet) throws SQLException;
    }

    @FunctionalInterface
    public interface StatementBinder {
        void bind(PreparedStatement statement) throws SQLException;
    }

    public static class DatabaseConfig {
        private static final String MYSQL_PARAMS = "?useSSL=false&allowPublicKeyRetrieval=true&serverTimezone=UTC";

        private String driver;
        private String url;
        private String serverUrl;
        private String databaseName;
        private String user;
        private String password;
        private int wafOrgId;
        private int blockThreshold;
        private int loginFailMax;
        private long loginFailWindowMs;
        private int rateLimitMax;
        private long rateLimitWindowMs;
        private int attackStrikeMax;
        private long attackStrikeWindowMs;
        private long blockDurationMs;

        public DatabaseConfig() {
            this.driver = "com.mysql.cj.jdbc.Driver";
            this.url = "jdbc:mysql://localhost:3306/threatgate" + MYSQL_PARAMS;
            this.serverUrl = "jdbc:mysql://localhost:3306/" + MYSQL_PARAMS;
            this.databaseName = "threatgate";
            this.user = "root";
            this.password = "";
            this.wafOrgId = 1;
            this.blockThreshold = 50;
            this.loginFailMax = 5;
            this.loginFailWindowMs = 60_000L;
            this.rateLimitMax = 100;
            this.rateLimitWindowMs = 10_000L;
            this.attackStrikeMax = 8;
            this.attackStrikeWindowMs = 60_000L;
            this.blockDurationMs = 300_000L;
        }

        public static DatabaseConfig load(String primaryPath, String fallbackPath) {
            DatabaseConfig config = new DatabaseConfig();
            File primary = primaryPath != null ? new File(primaryPath) : null;
            File fallback = fallbackPath != null ? new File(fallbackPath) : null;
            File target = null;

            if (primary != null && primary.exists() && primary.isFile()) {
                target = primary;
            } else if (fallback != null && fallback.exists() && fallback.isFile()) {
                target = fallback;
            }

            if (target != null) {
                Properties properties = new Properties();
                try (FileInputStream input = new FileInputStream(target)) {
                    properties.load(input);
                    config.applyProperties(properties);
                } catch (IOException ignored) {
                }
            }
            return config;
        }

        private void applyProperties(Properties properties) {
            this.driver = readString(properties, "db.driver", driver);
            this.url = readString(properties, "db.url", url);
            if (properties.containsKey("db.serverUrl")) {
                this.serverUrl = properties.getProperty("db.serverUrl", "").trim();
            }
            this.databaseName = sanitizeDatabaseName(readString(properties, "db.name", databaseName));
            this.user = readString(properties, "db.user", user);
            this.password = properties.getProperty("db.password", password);
            this.wafOrgId = readInt(properties, "waf.orgId", wafOrgId);
            this.blockThreshold = readInt(properties, "waf.blockThreshold", blockThreshold);
            this.loginFailMax = readInt(properties, "waf.loginFailMax", loginFailMax);
            this.loginFailWindowMs = readLong(properties, "waf.loginFailWindowMs", loginFailWindowMs);
            this.rateLimitMax = readInt(properties, "waf.rateLimitMax", rateLimitMax);
            this.rateLimitWindowMs = readLong(properties, "waf.rateLimitWindowMs", rateLimitWindowMs);
            this.attackStrikeMax = readInt(properties, "waf.attackStrikeMax", attackStrikeMax);
            this.attackStrikeWindowMs = readLong(properties, "waf.attackStrikeWindowMs", attackStrikeWindowMs);
            this.blockDurationMs = readLong(properties, "waf.blockDurationMs", blockDurationMs);
        }

        public void saveToFile(String filePath) throws IOException {
            File file = new File(filePath);
            File parent = file.getParentFile();
            if (parent != null && !parent.exists()) {
                parent.mkdirs();
            }
            Properties properties = new Properties();
            properties.setProperty("db.driver", driver);
            properties.setProperty("db.url", url);
            properties.setProperty("db.serverUrl", serverUrl != null ? serverUrl : "");
            properties.setProperty("db.name", databaseName);
            properties.setProperty("db.user", user);
            properties.setProperty("db.password", password != null ? password : "");
            properties.setProperty("waf.orgId", String.valueOf(wafOrgId));
            properties.setProperty("waf.blockThreshold", String.valueOf(blockThreshold));
            properties.setProperty("waf.loginFailMax", String.valueOf(loginFailMax));
            properties.setProperty("waf.loginFailWindowMs", String.valueOf(loginFailWindowMs));
            properties.setProperty("waf.rateLimitMax", String.valueOf(rateLimitMax));
            properties.setProperty("waf.rateLimitWindowMs", String.valueOf(rateLimitWindowMs));
            properties.setProperty("waf.attackStrikeMax", String.valueOf(attackStrikeMax));
            properties.setProperty("waf.attackStrikeWindowMs", String.valueOf(attackStrikeWindowMs));
            properties.setProperty("waf.blockDurationMs", String.valueOf(blockDurationMs));

            try (FileOutputStream output = new FileOutputStream(file)) {
                properties.store(output, null);
            }
        }

        private static String sanitizeDatabaseName(String candidate) {
            if (candidate == null || !candidate.matches("[a-zA-Z0-9_]+")) {
                return "threatgate";
            }
            return candidate;
        }

        private static String readString(Properties properties, String key, String defaultValue) {
            String value = properties.getProperty(key);
            return value != null && !value.trim().isEmpty() ? value.trim() : defaultValue;
        }

        private static int readInt(Properties properties, String key, int defaultValue) {
            String value = properties.getProperty(key);
            if (value == null || value.trim().isEmpty()) {
                return defaultValue;
            }
            try {
                return Integer.parseInt(value.trim());
            } catch (NumberFormatException e) {
                return defaultValue;
            }
        }

        private static long readLong(Properties properties, String key, long defaultValue) {
            String value = properties.getProperty(key);
            if (value == null || value.trim().isEmpty()) {
                return defaultValue;
            }
            try {
                return Long.parseLong(value.trim());
            } catch (NumberFormatException e) {
                return defaultValue;
            }
        }

        public String getDriver() {
            return driver;
        }

        public void setDriver(String driver) {
            this.driver = driver;
        }

        public String getUrl() {
            return url;
        }

        public void setUrl(String url) {
            this.url = url;
        }

        public String getServerUrl() {
            return serverUrl;
        }

        public void setServerUrl(String serverUrl) {
            this.serverUrl = serverUrl;
        }

        public String getDatabaseName() {
            return databaseName;
        }

        public void setDatabaseName(String databaseName) {
            this.databaseName = sanitizeDatabaseName(databaseName);
        }

        public String getUser() {
            return user;
        }

        public void setUser(String user) {
            this.user = user;
        }

        public String getPassword() {
            return password;
        }

        public void setPassword(String password) {
            this.password = password != null ? password : "";
        }

        public int getWafOrgId() {
            return wafOrgId;
        }

        public int getBlockThreshold() {
            return blockThreshold;
        }

        public int getLoginFailMax() {
            return loginFailMax;
        }

        public long getLoginFailWindowMs() {
            return loginFailWindowMs;
        }

        public int getRateLimitMax() {
            return rateLimitMax;
        }

        public long getRateLimitWindowMs() {
            return rateLimitWindowMs;
        }

        public int getAttackStrikeMax() {
            return attackStrikeMax;
        }

        public long getAttackStrikeWindowMs() {
            return attackStrikeWindowMs;
        }

        public long getBlockDurationMs() {
            return blockDurationMs;
        }
    }

    public static class DatabaseConnection {
        private final DatabaseConfig config;
        private volatile String lastError;

        public DatabaseConnection(DatabaseConfig config) {
            this.config = config;
            this.lastError = "";
            DriverManager.setLoginTimeout(15);
        }

        public void loadDriver() throws DatabaseException {
            try {
                Class.forName(config.getDriver());
            } catch (ClassNotFoundException e) {
                this.lastError = "JDBC driver class not found: " + config.getDriver();
                throw new DatabaseException(lastError, e);
            }
        }

        public Connection getServerConnection() throws DatabaseException {
            loadDriver();
            try {
                return DriverManager.getConnection(config.getServerUrl(), config.getUser(), config.getPassword());
            } catch (SQLException e) {
                String root = rootCauseMessage(e);
                this.lastError = e.getMessage() + (root.isEmpty() ? "" : " | Cause: " + root);
                throw new DatabaseException("Failed to connect to database server: " + this.lastError, e);
            }
        }

        public Connection getConnection() throws DatabaseException {
            loadDriver();
            try {
                return DriverManager.getConnection(config.getUrl(), config.getUser(), config.getPassword());
            } catch (SQLException e) {
                String root = rootCauseMessage(e);
                this.lastError = e.getMessage() + (root.isEmpty() ? "" : " | Cause: " + root);
                throw new DatabaseException("Failed to connect to ThreatGate database: " + this.lastError, e);
            }
        }

        private static String rootCauseMessage(Throwable throwable) {
            Throwable cursor = throwable;
            while (cursor.getCause() != null && cursor.getCause() != cursor) {
                cursor = cursor.getCause();
            }
            if (cursor == throwable) {
                return "";
            }
            String msg = cursor.getMessage();
            return cursor.getClass().getSimpleName() + (msg != null && !msg.isEmpty() ? ": " + msg : "");
        }

        public void ensureDatabaseExists() throws DatabaseException {
            if (config.getServerUrl() == null || config.getServerUrl().trim().isEmpty()) {
                return;
            }
            String safeDbName = config.getDatabaseName();
            String sql = "CREATE DATABASE IF NOT EXISTS `" + safeDbName
                    + "` CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci";
            try (Connection serverConnection = getServerConnection();
                 Statement statement = serverConnection.createStatement()) {
                statement.executeUpdate(sql);
            } catch (SQLException e) {
                this.lastError = e.getMessage();
                throw new DatabaseException("Failed to create database '" + safeDbName + "': " + e.getMessage(), e);
            }
        }

        public boolean testConnection() {
            try {
                loadDriver();
                ensureDatabaseExists();
                try (Connection connection = getConnection()) {
                    this.lastError = "";
                    return connection != null && !connection.isClosed();
                }
            } catch (DatabaseException | SQLException e) {
                this.lastError = e.getMessage() != null ? e.getMessage() : e.getClass().getSimpleName();
                return false;
            }
        }

        public DatabaseConfig getConfig() {
            return config;
        }

        public String getLastError() {
            return lastError;
        }
    }

    public static final class JdbcTemplateHelper {
        private JdbcTemplateHelper() {
        }

        public static <T> List<T> queryForList(
                Connection connection,
                String sql,
                StatementBinder binder,
                RowMapper<T> mapper) throws SQLException {
            List<T> results = new ArrayList<>();
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                if (binder != null) {
                    binder.bind(statement);
                }
                try (ResultSet resultSet = statement.executeQuery()) {
                    while (resultSet.next()) {
                        results.add(mapper.mapRow(resultSet));
                    }
                }
            }
            return results;
        }

        public static <T> Optional<T> queryForOptional(
                Connection connection,
                String sql,
                StatementBinder binder,
                RowMapper<T> mapper) throws SQLException {
            try (PreparedStatement statement = connection.prepareStatement(sql)) {
                if (binder != null) {
                    binder.bind(statement);
                }
                try (ResultSet resultSet = statement.executeQuery()) {
                    if (resultSet.next()) {
                        return Optional.of(mapper.mapRow(resultSet));
                    }
                }
            }
            return Optional.empty();
        }
    }
}
