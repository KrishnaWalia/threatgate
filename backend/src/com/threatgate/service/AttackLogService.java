package com.threatgate.service;

import com.threatgate.db.AttackLogJdbcDao;
import com.threatgate.exception.DatabaseException;
import com.threatgate.model.AttackLog;
import java.util.Comparator;
import java.util.List;
import java.util.stream.Collectors;

public class AttackLogService {
    private final AttackLogJdbcDao attackLogJdbcDao;
    private long totalRecordedCounter = 0L;

    public AttackLogService(AttackLogJdbcDao attackLogJdbcDao) {
        this.attackLogJdbcDao = attackLogJdbcDao;
    }

    public synchronized AttackLog recordLog(AttackLog log) throws DatabaseException {
        AttackLog saved = attackLogJdbcDao.insert(log);
        totalRecordedCounter++;
        return saved;
    }

    public List<AttackLog> listRecentLogs(int orgId, int limit) throws DatabaseException {
        int safeLimit = Math.max(1, Math.min(limit, 500));
        return attackLogJdbcDao.findRecentByOrg(orgId, safeLimit);
    }

    public List<AttackLog> listAllLogs(int orgId) throws DatabaseException {
        return attackLogJdbcDao.findAllByOrg(orgId);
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
