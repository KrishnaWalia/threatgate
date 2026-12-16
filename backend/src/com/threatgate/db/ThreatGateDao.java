package com.threatgate.db;

import com.threatgate.db.DatabaseManager.DatabaseConnection;
import com.threatgate.db.DatabaseManager.JdbcTemplateHelper;
import com.threatgate.exception.ThreatGateException.DatabaseException;
import com.threatgate.exception.ThreatGateException.InvalidDataException;
import com.threatgate.model.Models.AttackLog;
import com.threatgate.model.Models.BlockedIp;
import com.threatgate.model.Models.DetectionRule;
import com.threatgate.model.Models.Organization;
import com.threatgate.model.Models.User;
import java.sql.Connection;
import java.sql.PreparedStatement;
import java.sql.ResultSet;
import java.sql.SQLException;
import java.sql.Statement;
import java.sql.Timestamp;
import java.sql.Types;
import java.util.List;
import java.util.Optional;

/**
 * Consolidated JDBC Data Access Objects (PreparedStatement CRUD) for all 5 MySQL tables.
 */
public final class ThreatGateDao {
    private ThreatGateDao() {
    }

    public static class OrgDao {
        private static final String SELECT_COLUMNS = "SELECT id, name, created_at FROM orgs ";
        private final DatabaseConnection databaseConnection;

        public OrgDao(DatabaseConnection databaseConnection) {
            this.databaseConnection = databaseConnection;
        }

        public List<Organization> findAll() throws DatabaseException {
            String sql = SELECT_COLUMNS + "ORDER BY id ASC";
            try (Connection connection = databaseConnection.getConnection()) {
                return JdbcTemplateHelper.queryForList(connection, sql, null, OrgDao::mapRow);
            } catch (SQLException e) {
                throw new DatabaseException("Failed to list organizations: " + e.getMessage(), e);
            }
        }

        public Optional<Organization> findById(int id) throws DatabaseException {
            String sql = SELECT_COLUMNS + "WHERE id = ?";
            try (Connection connection = databaseConnection.getConnection()) {
                return JdbcTemplateHelper.queryForOptional(
                        connection, sql, statement -> statement.setInt(1, id), OrgDao::mapRow);
            } catch (SQLException e) {
                throw new DatabaseException("Failed to find organization by ID: " + e.getMessage(), e);
            }
        }

        public Organization create(Organization organization) throws DatabaseException {
            String sql = "INSERT INTO orgs (name) VALUES (?)";
            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
                statement.setString(1, organization.getName());
                statement.executeUpdate();
                try (ResultSet keys = statement.getGeneratedKeys()) {
                    if (keys.next()) {
                        organization.setId(keys.getInt(1));
                    }
                }
                return organization;
            } catch (SQLException e) {
                throw new DatabaseException("Failed to create organization: " + e.getMessage(), e);
            }
        }

        private static Organization mapRow(ResultSet rs) throws SQLException {
            return new Organization(rs.getInt("id"), rs.getString("name"), rs.getTimestamp("created_at"));
        }
    }

    public static class UserDao {
        private static final String SELECT_COLUMNS =
                "SELECT id, org_id, email, password_hash, role, created_at FROM users ";
        private final DatabaseConnection databaseConnection;

        public UserDao(DatabaseConnection databaseConnection) {
            this.databaseConnection = databaseConnection;
        }

        public Optional<User> findByEmail(String email) throws DatabaseException {
            String sql = SELECT_COLUMNS + "WHERE email = ?";
            try (Connection connection = databaseConnection.getConnection()) {
                return JdbcTemplateHelper.queryForOptional(
                        connection, sql, st -> st.setString(1, email.trim().toLowerCase()), UserDao::mapRow);
            } catch (SQLException e) {
                throw new DatabaseException("Failed to find user by email: " + e.getMessage(), e);
            }
        }

        public Optional<User> findById(int id) throws DatabaseException {
            String sql = SELECT_COLUMNS + "WHERE id = ?";
            try (Connection connection = databaseConnection.getConnection()) {
                return JdbcTemplateHelper.queryForOptional(
                        connection, sql, st -> st.setInt(1, id), UserDao::mapRow);
            } catch (SQLException e) {
                throw new DatabaseException("Failed to find user by ID: " + e.getMessage(), e);
            }
        }

        public List<User> findAllByOrg(int orgId) throws DatabaseException {
            String sql = SELECT_COLUMNS + "WHERE org_id = ? ORDER BY id ASC";
            try (Connection connection = databaseConnection.getConnection()) {
                return JdbcTemplateHelper.queryForList(
                        connection, sql, st -> st.setInt(1, orgId), UserDao::mapRow);
            } catch (SQLException e) {
                throw new DatabaseException("Failed to list users for org: " + e.getMessage(), e);
            }
        }

        public User create(User user) throws DatabaseException, InvalidDataException {
            String sql = "INSERT INTO users (org_id, email, password_hash, role) VALUES (?, ?, ?, ?)";
            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
                statement.setInt(1, user.getOrgId());
                statement.setString(2, user.getEmail());
                statement.setString(3, user.getPasswordHash());
                statement.setString(4, user.getRole());
                statement.executeUpdate();
                try (ResultSet keys = statement.getGeneratedKeys()) {
                    if (keys.next()) {
                        user.setId(keys.getInt(1));
                    }
                }
                return user;
            } catch (SQLException e) {
                String sqlState = e.getSQLState();
                if ((sqlState != null && sqlState.startsWith("23"))
                        || e.getErrorCode() == 1062
                        || e.getErrorCode() == 23505) {
                    throw new InvalidDataException("An account with that email already exists.", e);
                }
                throw new DatabaseException("Failed to create user: " + e.getMessage(), e);
            }
        }

        public boolean updateRole(int userId, String role) throws DatabaseException {
            String sql = "UPDATE users SET role = ? WHERE id = ?";
            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setString(1, "admin".equalsIgnoreCase(role) ? "admin" : "viewer");
                statement.setInt(2, userId);
                return statement.executeUpdate() > 0;
            } catch (SQLException e) {
                throw new DatabaseException("Failed to update user role: " + e.getMessage(), e);
            }
        }

        public boolean deleteById(int userId) throws DatabaseException {
            String sql = "DELETE FROM users WHERE id = ?";
            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setInt(1, userId);
                return statement.executeUpdate() > 0;
            } catch (SQLException e) {
                throw new DatabaseException("Failed to delete user: " + e.getMessage(), e);
            }
        }

        private static User mapRow(ResultSet rs) throws SQLException {
            return new User(
                    rs.getInt("id"),
                    rs.getInt("org_id"),
                    rs.getString("email"),
                    rs.getString("password_hash"),
                    rs.getString("role"),
                    rs.getTimestamp("created_at")
            );
        }
    }

    public static class RuleDao {
        private static final String SELECT_COLUMNS =
                "SELECT id, org_id, category, pattern, weight, is_active, description, created_at FROM rules ";
        private final DatabaseConnection databaseConnection;

        public RuleDao(DatabaseConnection databaseConnection) {
            this.databaseConnection = databaseConnection;
        }

        public List<DetectionRule> findAllByOrg(int orgId) throws DatabaseException {
            String sql = SELECT_COLUMNS + "WHERE org_id = ? ORDER BY id ASC";
            try (Connection connection = databaseConnection.getConnection()) {
                return JdbcTemplateHelper.queryForList(
                        connection, sql, st -> st.setInt(1, orgId), RuleDao::mapRow);
            } catch (SQLException e) {
                throw new DatabaseException("Failed to load detection rules: " + e.getMessage(), e);
            }
        }

        public Optional<DetectionRule> findById(int orgId, int ruleId) throws DatabaseException {
            String sql = SELECT_COLUMNS + "WHERE org_id = ? AND id = ?";
            try (Connection connection = databaseConnection.getConnection()) {
                return JdbcTemplateHelper.queryForOptional(
                        connection,
                        sql,
                        st -> {
                            st.setInt(1, orgId);
                            st.setInt(2, ruleId);
                        },
                        RuleDao::mapRow
                );
            } catch (SQLException e) {
                throw new DatabaseException("Failed to find detection rule: " + e.getMessage(), e);
            }
        }

        public DetectionRule create(DetectionRule rule) throws DatabaseException {
            String sql = "INSERT INTO rules (org_id, category, pattern, weight, is_active, description) VALUES (?, ?, ?, ?, ?, ?)";
            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
                statement.setInt(1, rule.getOrgId());
                statement.setString(2, rule.getCategory());
                statement.setString(3, rule.getPattern());
                statement.setInt(4, rule.getWeight());
                statement.setBoolean(5, rule.isActive());
                statement.setString(6, rule.getDescription());
                statement.executeUpdate();
                try (ResultSet keys = statement.getGeneratedKeys()) {
                    if (keys.next()) {
                        rule.setId(keys.getInt(1));
                    }
                }
                return rule;
            } catch (SQLException e) {
                throw new DatabaseException("Failed to insert detection rule: " + e.getMessage(), e);
            }
        }

        public boolean update(int orgId, int ruleId, boolean active, int weight) throws DatabaseException {
            String sql = "UPDATE rules SET is_active = ?, weight = ? WHERE id = ? AND org_id = ?";
            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setBoolean(1, active);
                statement.setInt(2, weight);
                statement.setInt(3, ruleId);
                statement.setInt(4, orgId);
                return statement.executeUpdate() > 0;
            } catch (SQLException e) {
                throw new DatabaseException("Failed to update detection rule: " + e.getMessage(), e);
            }
        }

        public boolean updateFull(DetectionRule rule) throws DatabaseException {
            String sql = "UPDATE rules SET category = ?, pattern = ?, weight = ?, is_active = ?, description = ? WHERE id = ? AND org_id = ?";
            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setString(1, rule.getCategory());
                statement.setString(2, rule.getPattern());
                statement.setInt(3, rule.getWeight());
                statement.setBoolean(4, rule.isActive());
                statement.setString(5, rule.getDescription());
                statement.setInt(6, rule.getId());
                statement.setInt(7, rule.getOrgId());
                return statement.executeUpdate() > 0;
            } catch (SQLException e) {
                throw new DatabaseException("Failed to update detection rule details: " + e.getMessage(), e);
            }
        }

        public boolean deleteById(int orgId, int ruleId) throws DatabaseException {
            String sql = "DELETE FROM rules WHERE id = ? AND org_id = ?";
            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setInt(1, ruleId);
                statement.setInt(2, orgId);
                return statement.executeUpdate() > 0;
            } catch (SQLException e) {
                throw new DatabaseException("Failed to delete detection rule: " + e.getMessage(), e);
            }
        }

        private static DetectionRule mapRow(ResultSet rs) throws SQLException {
            return new DetectionRule(
                    rs.getInt("id"),
                    rs.getInt("org_id"),
                    rs.getString("category"),
                    rs.getString("pattern"),
                    rs.getInt("weight"),
                    rs.getBoolean("is_active"),
                    rs.getString("description"),
                    rs.getTimestamp("created_at")
            );
        }
    }

    public static class AttackLogDao {
        private static final String SELECT_COLUMNS =
                "SELECT id, org_id, ip_address, method, path, category, risk_score, action, matched_rule_id, user_agent, request_body, created_at FROM attack_logs ";
        private final DatabaseConnection databaseConnection;

        public AttackLogDao(DatabaseConnection databaseConnection) {
            this.databaseConnection = databaseConnection;
        }

        public AttackLog insert(AttackLog log) throws DatabaseException {
            String sql = "INSERT INTO attack_logs "
                    + "(org_id, ip_address, method, path, category, risk_score, action, matched_rule_id, user_agent, request_body, created_at) "
                    + "VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?, ?)";
            Timestamp createdAt = log.getCreatedAt() != null
                    ? log.getCreatedAt()
                    : new Timestamp(System.currentTimeMillis());
            log.setCreatedAt(createdAt);

            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql, Statement.RETURN_GENERATED_KEYS)) {
                statement.setInt(1, log.getOrgId());
                statement.setString(2, log.getIpAddress());
                statement.setString(3, log.getMethod());
                statement.setString(4, log.getPath());
                statement.setString(5, log.getCategory());
                statement.setInt(6, log.getRiskScore());
                statement.setString(7, log.getAction());
                if (log.getMatchedRuleId() != null) {
                    statement.setInt(8, log.getMatchedRuleId());
                } else {
                    statement.setNull(8, Types.INTEGER);
                }
                if (log.getUserAgent() != null) {
                    statement.setString(9, log.getUserAgent());
                } else {
                    statement.setNull(9, Types.VARCHAR);
                }
                if (log.getRequestBody() != null && !log.getRequestBody().isEmpty()) {
                    statement.setString(10, log.getRequestBody());
                } else {
                    statement.setNull(10, Types.VARCHAR);
                }
                statement.setTimestamp(11, createdAt);
                statement.executeUpdate();
                try (ResultSet keys = statement.getGeneratedKeys()) {
                    if (keys.next()) {
                        log.setId(keys.getLong(1));
                    }
                }
                return log;
            } catch (SQLException e) {
                throw new DatabaseException("Failed to insert attack log: " + e.getMessage(), e);
            }
        }

        public List<AttackLog> findRecentByOrg(int orgId, int limit) throws DatabaseException {
            String sql = SELECT_COLUMNS + "WHERE org_id = ? ORDER BY created_at DESC, id DESC LIMIT ?";
            int safeLimit = Math.max(1, Math.min(limit, 5000));
            try (Connection connection = databaseConnection.getConnection()) {
                return JdbcTemplateHelper.queryForList(
                        connection,
                        sql,
                        st -> {
                            st.setInt(1, orgId);
                            st.setInt(2, safeLimit);
                        },
                        AttackLogDao::mapRow
                );
            } catch (SQLException e) {
                throw new DatabaseException("Failed to query recent attack logs: " + e.getMessage(), e);
            }
        }

        public List<AttackLog> findAllByOrg(int orgId) throws DatabaseException {
            String sql = SELECT_COLUMNS + "WHERE org_id = ? ORDER BY created_at DESC, id DESC";
            try (Connection connection = databaseConnection.getConnection()) {
                return JdbcTemplateHelper.queryForList(
                        connection, sql, st -> st.setInt(1, orgId), AttackLogDao::mapRow);
            } catch (SQLException e) {
                throw new DatabaseException("Failed to query all attack logs: " + e.getMessage(), e);
            }
        }

        public long[] countByAction(int orgId) throws DatabaseException {
            String sql = "SELECT COUNT(*) AS total_requests, "
                    + "COALESCE(SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END), 0) AS total_blocked, "
                    + "COALESCE(SUM(CASE WHEN action = 'allowed' THEN 1 ELSE 0 END), 0) AS total_allowed "
                    + "FROM attack_logs WHERE org_id = ?";
            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setInt(1, orgId);
                try (ResultSet rs = statement.executeQuery()) {
                    if (rs.next()) {
                        return new long[] {
                                rs.getLong("total_requests"),
                                rs.getLong("total_blocked"),
                                rs.getLong("total_allowed")
                        };
                    }
                }
                return new long[] { 0L, 0L, 0L };
            } catch (SQLException e) {
                throw new DatabaseException("Failed to aggregate attack log counts: " + e.getMessage(), e);
            }
        }

        public int deleteOlderThan(int orgId, Timestamp cutoff) throws DatabaseException {
            String sql = "DELETE FROM attack_logs WHERE org_id = ? AND created_at < ?";
            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setInt(1, orgId);
                statement.setTimestamp(2, cutoff);
                return statement.executeUpdate();
            } catch (SQLException e) {
                throw new DatabaseException("Failed to delete older attack logs: " + e.getMessage(), e);
            }
        }

        private static AttackLog mapRow(ResultSet rs) throws SQLException {
            int rawRuleId = rs.getInt("matched_rule_id");
            Integer matchedRuleId = rs.wasNull() ? null : rawRuleId;
            return new AttackLog(
                    rs.getLong("id"),
                    rs.getInt("org_id"),
                    rs.getString("ip_address"),
                    rs.getString("method"),
                    rs.getString("path"),
                    rs.getString("category"),
                    rs.getInt("risk_score"),
                    rs.getString("action"),
                    matchedRuleId,
                    rs.getString("user_agent"),
                    rs.getString("request_body"),
                    rs.getTimestamp("created_at")
            );
        }
    }

    public static class BlockedIpDao {
        private static final String SELECT_COLUMNS =
                "SELECT id, org_id, ip_address, reason, blocked_at, expires_at FROM blocked_ips ";
        private final DatabaseConnection databaseConnection;

        public BlockedIpDao(DatabaseConnection databaseConnection) {
            this.databaseConnection = databaseConnection;
        }

        public BlockedIp upsertBlock(BlockedIp block) throws DatabaseException {
            String updateSql = "UPDATE blocked_ips SET reason = ?, blocked_at = ?, expires_at = ? "
                    + "WHERE org_id = ? AND ip_address = ?";
            String insertSql = "INSERT INTO blocked_ips (org_id, ip_address, reason, blocked_at, expires_at) "
                    + "VALUES (?, ?, ?, ?, ?)";
            Timestamp blockedAt = block.getBlockedAt() != null
                    ? block.getBlockedAt()
                    : new Timestamp(System.currentTimeMillis());

            try (Connection connection = databaseConnection.getConnection()) {
                int updated;
                try (PreparedStatement statement = connection.prepareStatement(updateSql)) {
                    setNullableString(statement, 1, block.getReason());
                    statement.setTimestamp(2, blockedAt);
                    setNullableTimestamp(statement, 3, block.getExpiresAt());
                    statement.setInt(4, block.getOrgId());
                    statement.setString(5, block.getIpAddress());
                    updated = statement.executeUpdate();
                }

                if (updated == 0) {
                    try (PreparedStatement statement = connection.prepareStatement(insertSql)) {
                        statement.setInt(1, block.getOrgId());
                        statement.setString(2, block.getIpAddress());
                        setNullableString(statement, 3, block.getReason());
                        statement.setTimestamp(4, blockedAt);
                        setNullableTimestamp(statement, 5, block.getExpiresAt());
                        statement.executeUpdate();
                    }
                }

                String selectSql = SELECT_COLUMNS + "WHERE org_id = ? AND ip_address = ?";
                return JdbcTemplateHelper.queryForOptional(
                        connection,
                        selectSql,
                        st -> {
                            st.setInt(1, block.getOrgId());
                            st.setString(2, block.getIpAddress());
                        },
                        BlockedIpDao::mapRow
                ).orElse(block);
            } catch (SQLException e) {
                throw new DatabaseException("Failed to upsert blocked IP: " + e.getMessage(), e);
            }
        }

        public List<BlockedIp> findActiveByOrg(int orgId) throws DatabaseException {
            String sql = SELECT_COLUMNS
                    + "WHERE org_id = ? AND (expires_at IS NULL OR expires_at > ?) ORDER BY blocked_at DESC";
            Timestamp now = new Timestamp(System.currentTimeMillis());
            try (Connection connection = databaseConnection.getConnection()) {
                return JdbcTemplateHelper.queryForList(
                        connection,
                        sql,
                        st -> {
                            st.setInt(1, orgId);
                            st.setTimestamp(2, now);
                        },
                        BlockedIpDao::mapRow
                );
            } catch (SQLException e) {
                throw new DatabaseException("Failed to query active blocked IPs: " + e.getMessage(), e);
            }
        }

        public Optional<BlockedIp> findActiveByOrgAndIp(int orgId, String ipAddress) throws DatabaseException {
            String sql = SELECT_COLUMNS
                    + "WHERE org_id = ? AND ip_address = ? AND (expires_at IS NULL OR expires_at > ?) LIMIT 1";
            Timestamp now = new Timestamp(System.currentTimeMillis());
            try (Connection connection = databaseConnection.getConnection()) {
                return JdbcTemplateHelper.queryForOptional(
                        connection,
                        sql,
                        st -> {
                            st.setInt(1, orgId);
                            st.setString(2, ipAddress);
                            st.setTimestamp(3, now);
                        },
                        BlockedIpDao::mapRow
                );
            } catch (SQLException e) {
                throw new DatabaseException("Failed to check active blocked IP: " + e.getMessage(), e);
            }
        }

        public Optional<BlockedIp> findById(int orgId, int id) throws DatabaseException {
            String sql = SELECT_COLUMNS + "WHERE org_id = ? AND id = ?";
            try (Connection connection = databaseConnection.getConnection()) {
                return JdbcTemplateHelper.queryForOptional(
                        connection,
                        sql,
                        st -> {
                            st.setInt(1, orgId);
                            st.setInt(2, id);
                        },
                        BlockedIpDao::mapRow
                );
            } catch (SQLException e) {
                throw new DatabaseException("Failed to find blocked IP by ID: " + e.getMessage(), e);
            }
        }

        public Optional<BlockedIp> deleteById(int orgId, int id) throws DatabaseException {
            Optional<BlockedIp> existing = findById(orgId, id);
            if (existing.isEmpty()) {
                return Optional.empty();
            }
            String deleteSql = "DELETE FROM blocked_ips WHERE id = ? AND org_id = ?";
            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(deleteSql)) {
                statement.setInt(1, id);
                statement.setInt(2, orgId);
                statement.executeUpdate();
                return existing;
            } catch (SQLException e) {
                throw new DatabaseException("Failed to delete blocked IP: " + e.getMessage(), e);
            }
        }

        public int purgeExpired() throws DatabaseException {
            String sql = "DELETE FROM blocked_ips WHERE expires_at IS NOT NULL AND expires_at <= ?";
            Timestamp now = new Timestamp(System.currentTimeMillis());
            try (Connection connection = databaseConnection.getConnection();
                 PreparedStatement statement = connection.prepareStatement(sql)) {
                statement.setTimestamp(1, now);
                return statement.executeUpdate();
            } catch (SQLException e) {
                throw new DatabaseException("Failed to purge expired IP blocks: " + e.getMessage(), e);
            }
        }

        private void setNullableString(PreparedStatement statement, int index, String value) throws SQLException {
            if (value != null) {
                statement.setString(index, value);
            } else {
                statement.setNull(index, Types.VARCHAR);
            }
        }

        private void setNullableTimestamp(PreparedStatement statement, int index, Timestamp value) throws SQLException {
            if (value != null) {
                statement.setTimestamp(index, value);
            } else {
                statement.setNull(index, Types.TIMESTAMP);
            }
        }

        private static BlockedIp mapRow(ResultSet rs) throws SQLException {
            return new BlockedIp(
                    rs.getInt("id"),
                    rs.getInt("org_id"),
                    rs.getString("ip_address"),
                    rs.getString("reason"),
                    rs.getTimestamp("blocked_at"),
                    rs.getTimestamp("expires_at")
            );
        }
    }
}
