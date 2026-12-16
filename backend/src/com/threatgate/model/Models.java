package com.threatgate.model;

import java.io.Serial;
import java.io.Serializable;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Collections;
import java.util.List;
import java.util.Objects;
import java.util.Optional;
import java.util.StringJoiner;

/**
 * Consolidated domain models, repository contracts, inspection payloads, analytics DTOs, and CSV codec.
 */
public final class Models {
    private Models() {
    }

    public interface Identifiable<ID> {
        ID getId();
    }

    public interface DataRepository<T extends Identifiable<ID>, ID> {
        T save(T entity);

        Optional<T> findById(ID id);

        List<T> findAll();

        boolean deleteById(ID id);

        int count();
    }

    public static class Organization implements Identifiable<Integer>, Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private int id;
        private String name;
        private Timestamp createdAt;

        public Organization() {
            this.name = "";
            this.createdAt = new Timestamp(System.currentTimeMillis());
        }

        public Organization(int id, String name, Timestamp createdAt) {
            this.id = id;
            this.name = name != null ? name.trim() : "";
            this.createdAt = createdAt != null ? createdAt : new Timestamp(System.currentTimeMillis());
        }

        @Override
        public Integer getId() {
            return id;
        }

        public void setId(int id) {
            this.id = id;
        }

        public String getName() {
            return name;
        }

        public void setName(String name) {
            this.name = name != null ? name.trim() : "";
        }

        public Timestamp getCreatedAt() {
            return createdAt;
        }

        public void setCreatedAt(Timestamp createdAt) {
            this.createdAt = createdAt;
        }

        @Override
        public boolean equals(Object other) {
            if (this == other) {
                return true;
            }
            if (!(other instanceof Organization that)) {
                return false;
            }
            return id == that.id && Objects.equals(name, that.name);
        }

        @Override
        public int hashCode() {
            return Objects.hash(id, name);
        }

        @Override
        public String toString() {
            return String.format("Organization [id=%d, name='%s', createdAt=%s]", id, name, createdAt);
        }
    }

    public static class User implements Identifiable<Integer>, Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private int id;
        private int orgId;
        private String email;
        private String passwordHash;
        private String role;
        private Timestamp createdAt;

        public User() {
            this.orgId = 1;
            this.email = "";
            this.passwordHash = "";
            this.role = "viewer";
            this.createdAt = new Timestamp(System.currentTimeMillis());
        }

        public User(int id, int orgId, String email, String passwordHash, String role, Timestamp createdAt) {
            this.id = id;
            this.orgId = orgId;
            this.email = email != null ? email.trim().toLowerCase() : "";
            this.passwordHash = passwordHash != null ? passwordHash : "";
            this.role = "admin".equalsIgnoreCase(role) ? "admin" : "viewer";
            this.createdAt = createdAt != null ? createdAt : new Timestamp(System.currentTimeMillis());
        }

        @Override
        public Integer getId() {
            return id;
        }

        public void setId(int id) {
            this.id = id;
        }

        public int getOrgId() {
            return orgId;
        }

        public void setOrgId(int orgId) {
            this.orgId = orgId;
        }

        public String getEmail() {
            return email;
        }

        public void setEmail(String email) {
            this.email = email != null ? email.trim().toLowerCase() : "";
        }

        public String getPasswordHash() {
            return passwordHash;
        }

        public void setPasswordHash(String passwordHash) {
            this.passwordHash = passwordHash != null ? passwordHash : "";
        }

        public String getRole() {
            return role;
        }

        public void setRole(String role) {
            this.role = "admin".equalsIgnoreCase(role) ? "admin" : "viewer";
        }

        public Timestamp getCreatedAt() {
            return createdAt;
        }

        public void setCreatedAt(Timestamp createdAt) {
            this.createdAt = createdAt;
        }

        public boolean isAdmin() {
            return "admin".equalsIgnoreCase(role);
        }

        @Override
        public boolean equals(Object other) {
            if (this == other) {
                return true;
            }
            if (!(other instanceof User that)) {
                return false;
            }
            return id == that.id && orgId == that.orgId && Objects.equals(email, that.email);
        }

        @Override
        public int hashCode() {
            return Objects.hash(id, orgId, email);
        }

        @Override
        public String toString() {
            return String.format("User [id=%d, orgId=%d, email='%s', role='%s']", id, orgId, email, role);
        }
    }

    public static class DetectionRule
            implements Identifiable<Integer>, Comparable<DetectionRule>, Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private int id;
        private int orgId;
        private String category;
        private String pattern;
        private int weight;
        private boolean active;
        private String description;
        private Timestamp createdAt;

        public DetectionRule() {
            this.orgId = 1;
            this.category = "other";
            this.pattern = "";
            this.weight = 10;
            this.active = true;
            this.description = "";
            this.createdAt = new Timestamp(System.currentTimeMillis());
        }

        public DetectionRule(
                int id,
                int orgId,
                String category,
                String pattern,
                int weight,
                boolean active,
                String description,
                Timestamp createdAt) {
            this.id = id;
            this.orgId = orgId;
            this.category = category != null ? category.trim().toLowerCase() : "other";
            this.pattern = pattern != null ? pattern : "";
            this.weight = Math.max(1, Math.min(100, weight));
            this.active = active;
            this.description = description != null ? description : "";
            this.createdAt = createdAt != null ? createdAt : new Timestamp(System.currentTimeMillis());
        }

        @Override
        public Integer getId() {
            return id;
        }

        public void setId(int id) {
            this.id = id;
        }

        public int getOrgId() {
            return orgId;
        }

        public void setOrgId(int orgId) {
            this.orgId = orgId;
        }

        public String getCategory() {
            return category;
        }

        public void setCategory(String category) {
            this.category = category != null ? category.trim().toLowerCase() : "other";
        }

        public String getPattern() {
            return pattern;
        }

        public void setPattern(String pattern) {
            this.pattern = pattern != null ? pattern : "";
        }

        public int getWeight() {
            return weight;
        }

        public void setWeight(int weight) {
            this.weight = Math.max(1, Math.min(100, weight));
        }

        public boolean isActive() {
            return active;
        }

        public void setActive(boolean active) {
            this.active = active;
        }

        public String getDescription() {
            return description;
        }

        public void setDescription(String description) {
            this.description = description != null ? description : "";
        }

        public Timestamp getCreatedAt() {
            return createdAt;
        }

        public void setCreatedAt(Timestamp createdAt) {
            this.createdAt = createdAt;
        }

        public String toCsvRow() {
            return CsvCodec.joinFields(
                    String.valueOf(id),
                    String.valueOf(orgId),
                    CsvCodec.escapeField(category),
                    CsvCodec.escapeField(pattern),
                    String.valueOf(weight),
                    String.valueOf(active),
                    CsvCodec.escapeField(description),
                    CsvCodec.formatTimestampMillis(createdAt)
            );
        }

        public static DetectionRule fromCsvRow(String csvLine) {
            if (csvLine == null || csvLine.trim().isEmpty()) {
                throw new IllegalArgumentException("Empty CSV line cannot be parsed into a DetectionRule.");
            }
            List<String> parts = CsvCodec.parseRow(csvLine);
            if (parts.size() < 8) {
                throw new IllegalArgumentException("Invalid DetectionRule CSV row: expected 8 fields, got " + parts.size());
            }
            int parsedId = Integer.parseInt(parts.get(0).trim());
            int parsedOrgId = Integer.parseInt(parts.get(1).trim());
            String parsedCategory = parts.get(2).trim();
            String parsedPattern = parts.get(3);
            int parsedWeight = Integer.parseInt(parts.get(4).trim());
            boolean parsedActive = Boolean.parseBoolean(parts.get(5).trim());
            String parsedDescription = parts.get(6);
            Timestamp parsedCreated = CsvCodec.parseTimestampMillis(parts.get(7));
            return new DetectionRule(
                    parsedId,
                    parsedOrgId,
                    parsedCategory,
                    parsedPattern,
                    parsedWeight,
                    parsedActive,
                    parsedDescription,
                    parsedCreated
            );
        }

        @Override
        public int compareTo(DetectionRule other) {
            return Integer.compare(this.id, other.id);
        }

        @Override
        public boolean equals(Object other) {
            if (this == other) {
                return true;
            }
            if (!(other instanceof DetectionRule that)) {
                return false;
            }
            return id == that.id && orgId == that.orgId && Objects.equals(pattern, that.pattern);
        }

        @Override
        public int hashCode() {
            return Objects.hash(id, orgId, pattern);
        }

        @Override
        public String toString() {
            return String.format(
                    "DetectionRule [id=%d, category='%s', weight=%d, active=%s, description='%s']",
                    id, category, weight, active, description
            );
        }
    }

    public static class AttackLog
            implements Identifiable<Long>, Comparable<AttackLog>, Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private long id;
        private int orgId;
        private String ipAddress;
        private String method;
        private String path;
        private String category;
        private int riskScore;
        private String action;
        private Integer matchedRuleId;
        private String userAgent;
        private String requestBody;
        private Timestamp createdAt;

        public AttackLog() {
            this.orgId = 1;
            this.ipAddress = "127.0.0.1";
            this.method = "GET";
            this.path = "/";
            this.category = "none";
            this.riskScore = 0;
            this.action = "allowed";
            this.requestBody = "";
            this.createdAt = new Timestamp(System.currentTimeMillis());
        }

        public AttackLog(
                long id,
                int orgId,
                String ipAddress,
                String method,
                String path,
                String category,
                int riskScore,
                String action,
                Integer matchedRuleId,
                String userAgent,
                Timestamp createdAt) {
            this(id, orgId, ipAddress, method, path, category, riskScore, action, matchedRuleId, userAgent, "", createdAt);
        }

        public AttackLog(
                long id,
                int orgId,
                String ipAddress,
                String method,
                String path,
                String category,
                int riskScore,
                String action,
                Integer matchedRuleId,
                String userAgent,
                String requestBody,
                Timestamp createdAt) {
            this.id = id;
            this.orgId = orgId;
            this.ipAddress = ipAddress != null ? truncate(ipAddress, 45) : "unknown";
            this.method = method != null ? truncate(method.toUpperCase(), 10) : "GET";
            this.path = path != null ? truncate(path, 2048) : "/";
            this.category = category != null ? category.trim().toLowerCase() : "none";
            this.riskScore = Math.max(0, Math.min(100, riskScore));
            this.action = "blocked".equalsIgnoreCase(action) ? "blocked" : "allowed";
            this.matchedRuleId = matchedRuleId;
            this.userAgent = userAgent != null ? truncate(userAgent, 512) : null;
            this.requestBody = requestBody != null ? truncate(requestBody, 1024) : "";
            this.createdAt = createdAt != null ? createdAt : new Timestamp(System.currentTimeMillis());
        }

        private static String truncate(String value, int maxLength) {
            return value.length() <= maxLength ? value : value.substring(0, maxLength);
        }

        @Override
        public Long getId() {
            return id;
        }

        public void setId(long id) {
            this.id = id;
        }

        public int getOrgId() {
            return orgId;
        }

        public void setOrgId(int orgId) {
            this.orgId = orgId;
        }

        public String getIpAddress() {
            return ipAddress;
        }

        public void setIpAddress(String ipAddress) {
            this.ipAddress = ipAddress != null ? truncate(ipAddress, 45) : "unknown";
        }

        public String getMethod() {
            return method;
        }

        public void setMethod(String method) {
            this.method = method != null ? truncate(method.toUpperCase(), 10) : "GET";
        }

        public String getPath() {
            return path;
        }

        public void setPath(String path) {
            this.path = path != null ? truncate(path, 2048) : "/";
        }

        public String getCategory() {
            return category;
        }

        public void setCategory(String category) {
            this.category = category != null ? category.trim().toLowerCase() : "none";
        }

        public int getRiskScore() {
            return riskScore;
        }

        public void setRiskScore(int riskScore) {
            this.riskScore = Math.max(0, Math.min(100, riskScore));
        }

        public String getAction() {
            return action;
        }

        public void setAction(String action) {
            this.action = "blocked".equalsIgnoreCase(action) ? "blocked" : "allowed";
        }

        public Integer getMatchedRuleId() {
            return matchedRuleId;
        }

        public void setMatchedRuleId(Integer matchedRuleId) {
            this.matchedRuleId = matchedRuleId;
        }

        public String getUserAgent() {
            return userAgent;
        }

        public void setUserAgent(String userAgent) {
            this.userAgent = userAgent != null ? truncate(userAgent, 512) : null;
        }

        public String getRequestBody() {
            return requestBody;
        }

        public void setRequestBody(String requestBody) {
            this.requestBody = requestBody != null ? truncate(requestBody, 1024) : "";
        }

        public Timestamp getCreatedAt() {
            return createdAt;
        }

        public void setCreatedAt(Timestamp createdAt) {
            this.createdAt = createdAt;
        }

        public boolean isBlocked() {
            return "blocked".equalsIgnoreCase(action);
        }

        @Override
        public int compareTo(AttackLog other) {
            return Long.compare(this.id, other.id);
        }

        @Override
        public boolean equals(Object other) {
            if (this == other) {
                return true;
            }
            if (!(other instanceof AttackLog that)) {
                return false;
            }
            return id == that.id && orgId == that.orgId && Objects.equals(ipAddress, that.ipAddress);
        }

        @Override
        public int hashCode() {
            return Objects.hash(id, orgId, ipAddress);
        }

        @Override
        public String toString() {
            return String.format(
                    "AttackLog [id=%d, ip='%s', method='%s', path='%s', category='%s', risk=%d, action='%s']",
                    id, ipAddress, method, path, category, riskScore, action
            );
        }
    }

    public static class BlockedIp implements Identifiable<Integer>, Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private int id;
        private int orgId;
        private String ipAddress;
        private String reason;
        private Timestamp blockedAt;
        private Timestamp expiresAt;

        public BlockedIp() {
            this.orgId = 1;
            this.ipAddress = "";
            this.reason = "";
            this.blockedAt = new Timestamp(System.currentTimeMillis());
        }

        public BlockedIp(
                int id,
                int orgId,
                String ipAddress,
                String reason,
                Timestamp blockedAt,
                Timestamp expiresAt) {
            this.id = id;
            this.orgId = orgId;
            this.ipAddress = ipAddress != null ? ipAddress.trim() : "";
            this.reason = reason;
            this.blockedAt = blockedAt != null ? blockedAt : new Timestamp(System.currentTimeMillis());
            this.expiresAt = expiresAt;
        }

        @Override
        public Integer getId() {
            return id;
        }

        public void setId(int id) {
            this.id = id;
        }

        public int getOrgId() {
            return orgId;
        }

        public void setOrgId(int orgId) {
            this.orgId = orgId;
        }

        public String getIpAddress() {
            return ipAddress;
        }

        public void setIpAddress(String ipAddress) {
            this.ipAddress = ipAddress != null ? ipAddress.trim() : "";
        }

        public String getReason() {
            return reason;
        }

        public void setReason(String reason) {
            this.reason = reason;
        }

        public Timestamp getBlockedAt() {
            return blockedAt;
        }

        public void setBlockedAt(Timestamp blockedAt) {
            this.blockedAt = blockedAt;
        }

        public Timestamp getExpiresAt() {
            return expiresAt;
        }

        public void setExpiresAt(Timestamp expiresAt) {
            this.expiresAt = expiresAt;
        }

        public boolean isPermanent() {
            return expiresAt == null;
        }

        public boolean isActiveAt(long nowMillis) {
            return expiresAt == null || expiresAt.getTime() > nowMillis;
        }

        @Override
        public boolean equals(Object other) {
            if (this == other) {
                return true;
            }
            if (!(other instanceof BlockedIp that)) {
                return false;
            }
            return id == that.id && orgId == that.orgId && Objects.equals(ipAddress, that.ipAddress);
        }

        @Override
        public int hashCode() {
            return Objects.hash(id, orgId, ipAddress);
        }

        @Override
        public String toString() {
            return String.format(
                    "BlockedIp [id=%d, ip='%s', reason='%s', blockedAt=%s, expiresAt=%s]",
                    id, ipAddress, reason, blockedAt, expiresAt != null ? expiresAt : "Permanent"
            );
        }
    }

    public static class InspectionRequest implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private final int orgId;
        private final String ipAddress;
        private final String method;
        private final String url;
        private final String body;
        private final String userAgent;
        private final String referer;
        private final String cookie;
        private final int simulatedLoginStatus;

        public InspectionRequest(
                int orgId,
                String ipAddress,
                String method,
                String url,
                String body,
                String userAgent,
                String referer,
                String cookie,
                int simulatedLoginStatus) {
            this.orgId = orgId;
            this.ipAddress = ipAddress != null && !ipAddress.trim().isEmpty() ? ipAddress.trim() : "127.0.0.1";
            this.method = method != null && !method.trim().isEmpty() ? method.trim().toUpperCase() : "GET";
            this.url = url != null && !url.isEmpty() ? url : "/";
            this.body = body != null ? body : "";
            this.userAgent = userAgent != null ? userAgent : "";
            this.referer = referer != null ? referer : "";
            this.cookie = cookie != null ? cookie : "";
            this.simulatedLoginStatus = simulatedLoginStatus;
        }

        public InspectionRequest(int orgId, String ipAddress, String method, String url, String body, String userAgent) {
            this(orgId, ipAddress, method, url, body, userAgent, "", "", 0);
        }

        public int getOrgId() {
            return orgId;
        }

        public String getIpAddress() {
            return ipAddress;
        }

        public String getMethod() {
            return method;
        }

        public String getUrl() {
            return url;
        }

        public String getBody() {
            return body;
        }

        public String getUserAgent() {
            return userAgent;
        }

        public String getReferer() {
            return referer;
        }

        public String getCookie() {
            return cookie;
        }

        public int getSimulatedLoginStatus() {
            return simulatedLoginStatus;
        }

        @Override
        public String toString() {
            return String.format("InspectionRequest [ip='%s', method='%s', url='%s', simStatus=%d]",
                    ipAddress, method, url, simulatedLoginStatus);
        }
    }

    public static class RuleMatch implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private final int ruleId;
        private final String category;
        private final int weight;
        private final String where;
        private final String description;

        public RuleMatch(int ruleId, String category, int weight, String where, String description) {
            this.ruleId = ruleId;
            this.category = category;
            this.weight = weight;
            this.where = where;
            this.description = description;
        }

        public int getRuleId() {
            return ruleId;
        }

        public String getCategory() {
            return category;
        }

        public int getWeight() {
            return weight;
        }

        public String getWhere() {
            return where;
        }

        public String getDescription() {
            return description;
        }

        @Override
        public String toString() {
            return String.format("RuleMatch [ruleId=%d, category='%s', weight=%d, where='%s']",
                    ruleId, category, weight, where);
        }
    }

    public static class InspectionResult implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private final int riskScore;
        private final String category;
        private final Integer matchedRuleId;
        private final boolean blocked;
        private final ArrayList<RuleMatch> matches;

        public InspectionResult(
                int riskScore,
                String category,
                Integer matchedRuleId,
                boolean blocked,
                List<RuleMatch> matches) {
            this.riskScore = riskScore;
            this.category = category != null ? category : "none";
            this.matchedRuleId = matchedRuleId;
            this.blocked = blocked;
            this.matches = matches != null ? new ArrayList<>(matches) : new ArrayList<>();
        }

        public int getRiskScore() {
            return riskScore;
        }

        public String getCategory() {
            return category;
        }

        public Integer getMatchedRuleId() {
            return matchedRuleId;
        }

        public boolean isBlocked() {
            return blocked;
        }

        public List<RuleMatch> getMatches() {
            return Collections.unmodifiableList(matches);
        }

        @Override
        public String toString() {
            return String.format("InspectionResult [riskScore=%d, category='%s', matchedRuleId=%s, blocked=%s, matches=%d]",
                    riskScore, category, matchedRuleId, blocked, matches.size());
        }
    }

    public static class CategoryCount implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private final String category;
        private final long count;

        public CategoryCount(String category, long count) {
            this.category = category != null ? category : "none";
            this.count = count;
        }

        public String getCategory() {
            return category;
        }

        public long getCount() {
            return count;
        }

        @Override
        public String toString() {
            return String.format("CategoryCount [category='%s', count=%d]", category, count);
        }
    }

    public static class TimelineBucket implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private final String bucket;
        private final long allowed;
        private final long blocked;

        public TimelineBucket(String bucket, long allowed, long blocked) {
            this.bucket = bucket != null ? bucket : "";
            this.allowed = allowed;
            this.blocked = blocked;
        }

        public String getBucket() {
            return bucket;
        }

        public long getAllowed() {
            return allowed;
        }

        public long getBlocked() {
            return blocked;
        }

        @Override
        public String toString() {
            return String.format("TimelineBucket [bucket='%s', allowed=%d, blocked=%d]", bucket, allowed, blocked);
        }
    }

    public static class DashboardStats implements Serializable {
        @Serial
        private static final long serialVersionUID = 1L;

        private final long totalRequests;
        private final long totalBlocked;
        private final long totalAllowed;
        private final long activeBlockedIps;
        private final ArrayList<CategoryCount> byCategory;
        private final ArrayList<TimelineBucket> timeline;

        public DashboardStats(
                long totalRequests,
                long totalBlocked,
                long totalAllowed,
                long activeBlockedIps,
                List<CategoryCount> byCategory,
                List<TimelineBucket> timeline) {
            this.totalRequests = totalRequests;
            this.totalBlocked = totalBlocked;
            this.totalAllowed = totalAllowed;
            this.activeBlockedIps = activeBlockedIps;
            this.byCategory = byCategory != null ? new ArrayList<>(byCategory) : new ArrayList<>();
            this.timeline = timeline != null ? new ArrayList<>(timeline) : new ArrayList<>();
        }

        public long getTotalRequests() {
            return totalRequests;
        }

        public long getTotalBlocked() {
            return totalBlocked;
        }

        public long getTotalAllowed() {
            return totalAllowed;
        }

        public long getActiveBlockedIps() {
            return activeBlockedIps;
        }

        public List<CategoryCount> getByCategory() {
            return Collections.unmodifiableList(byCategory);
        }

        public List<TimelineBucket> getTimeline() {
            return Collections.unmodifiableList(timeline);
        }

        @Override
        public String toString() {
            return String.format(
                    "DashboardStats [total=%d, blocked=%d, allowed=%d, activeBlockedIps=%d, categories=%d, buckets=%d]",
                    totalRequests, totalBlocked, allowedOrZero(), activeBlockedIps, byCategory.size(), timeline.size()
            );
        }

        private long allowedOrZero() {
            return totalAllowed;
        }
    }

    public static final class CsvCodec {
        private CsvCodec() {
        }

        public static String escapeField(String value) {
            String safe = value != null ? value.replace("\"", "\"\"") : "";
            return "\"" + safe + "\"";
        }

        public static String joinFields(String... fields) {
            StringJoiner joiner = new StringJoiner(",");
            for (String field : fields) {
                joiner.add(field != null ? field : "");
            }
            return joiner.toString();
        }

        public static List<String> parseRow(String csvLine) {
            if (csvLine == null) {
                throw new IllegalArgumentException("CSV line cannot be null.");
            }
            List<String> tokens = new ArrayList<>();
            StringBuilder current = new StringBuilder();
            boolean inQuotes = false;

            for (int i = 0; i < csvLine.length(); i++) {
                char ch = csvLine.charAt(i);
                if (ch == '"') {
                    if (inQuotes && i + 1 < csvLine.length() && csvLine.charAt(i + 1) == '"') {
                        current.append('"');
                        i++;
                    } else {
                        inQuotes = !inQuotes;
                    }
                } else if (ch == ',' && !inQuotes) {
                    tokens.add(current.toString());
                    current.setLength(0);
                } else {
                    current.append(ch);
                }
            }
            tokens.add(current.toString());
            return tokens;
        }

        public static String formatTimestampMillis(Timestamp timestamp) {
            return timestamp != null ? String.valueOf(timestamp.getTime()) : "";
        }

        public static Timestamp parseTimestampMillis(String raw) {
            if (raw == null || raw.trim().isEmpty()) {
                return null;
            }
            return new Timestamp(Long.parseLong(raw.trim()));
        }
    }
}
