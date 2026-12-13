package com.threatgate.service;

import com.threatgate.db.BlockedIpJdbcDao;
import com.threatgate.exception.DatabaseException;
import com.threatgate.exception.EntityNotFoundException;
import com.threatgate.exception.InvalidDataException;
import com.threatgate.exception.UnauthorizedRoleException;
import com.threatgate.model.BlockedIp;
import com.threatgate.model.User;
import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;
import java.util.regex.Pattern;

public class BruteForceService {
    private static final Pattern LOGIN_PATH_PATTERN =
            Pattern.compile("/(login|signin|sign-in|auth(?:enticate)?)\\b", Pattern.CASE_INSENSITIVE);

    private final SlidingWindow failedLogins;
    private final SlidingWindow requestRate;
    private final SlidingWindow attackStrikes;
    private final int loginFailMax;
    private final int rateLimitMax;
    private final int attackStrikeMax;
    private final long blockDurationMs;

    private final BlockedIpJdbcDao blockedIpJdbcDao;
    private final AuthService authService;

    public BruteForceService(
            BlockedIpJdbcDao blockedIpJdbcDao,
            AuthService authService,
            int loginFailMax,
            long loginFailWindowMs,
            int rateLimitMax,
            long rateLimitWindowMs,
            int attackStrikeMax,
            long attackStrikeWindowMs,
            long blockDurationMs) {
        this.blockedIpJdbcDao = blockedIpJdbcDao;
        this.authService = authService;
        this.loginFailMax = loginFailMax;
        this.rateLimitMax = rateLimitMax;
        this.attackStrikeMax = attackStrikeMax;
        this.blockDurationMs = blockDurationMs;
        this.failedLogins = new SlidingWindow(loginFailWindowMs);
        this.requestRate = new SlidingWindow(rateLimitWindowMs);
        this.attackStrikes = new SlidingWindow(attackStrikeWindowMs);
    }

    public boolean isLoginPath(String url) {
        if (url == null || url.isEmpty()) {
            return false;
        }
        int qIdx = url.indexOf('?');
        String pathPart = qIdx == -1 ? url : url.substring(0, qIdx);
        return LOGIN_PATH_PATTERN.matcher(pathPart).find();
    }

    public synchronized Optional<BlockedIp> findActiveBlock(int orgId, String ipAddress) throws DatabaseException {
        return blockedIpJdbcDao.findActiveByOrgAndIp(orgId, ipAddress);
    }

    public Optional<BlockedIp> trackRequest(int orgId, String ipAddress) throws DatabaseException {
        int count = requestRate.hit(keyOf(orgId, ipAddress));
        if (count > rateLimitMax) {
            String reason = String.format(
                    "Rate limit exceeded (%d requests in %ds)",
                    count,
                    requestRate.getWindowMs() / 1000L
            );
            return Optional.of(blockIp(orgId, ipAddress, reason, blockDurationMs));
        }
        return Optional.empty();
    }

    public Optional<BlockedIp> trackAttack(int orgId, String ipAddress) throws DatabaseException {
        int count = attackStrikes.hit(keyOf(orgId, ipAddress));
        if (count >= attackStrikeMax) {
            String reason = String.format(
                    "Repeated attacks (%d malicious requests in %ds)",
                    count,
                    attackStrikes.getWindowMs() / 1000L
            );
            return Optional.of(blockIp(orgId, ipAddress, reason, blockDurationMs));
        }
        return Optional.empty();
    }

    public Optional<BlockedIp> trackFailedLogin(int orgId, String ipAddress) throws DatabaseException {
        int count = failedLogins.hit(keyOf(orgId, ipAddress));
        if (count >= loginFailMax) {
            String reason = String.format(
                    "Brute force: %d failed logins in %ds",
                    count,
                    failedLogins.getWindowMs() / 1000L
            );
            return Optional.of(blockIp(orgId, ipAddress, reason, blockDurationMs));
        }
        return Optional.empty();
    }

    public void clearFailedLogins(int orgId, String ipAddress) {
        failedLogins.reset(keyOf(orgId, ipAddress));
    }

    public void clearAllWindows(int orgId, String ipAddress) {
        String key = keyOf(orgId, ipAddress);
        failedLogins.reset(key);
        requestRate.reset(key);
        attackStrikes.reset(key);
    }

    public synchronized BlockedIp blockIp(int orgId, String ipAddress, String reason, Long durationMs)
            throws DatabaseException {
        long now = System.currentTimeMillis();
        Timestamp blockedAt = new Timestamp(now);
        Timestamp expiresAt = durationMs != null && durationMs > 0
                ? new Timestamp(now + durationMs)
                : null;
        BlockedIp candidate = new BlockedIp(0, orgId, ipAddress, reason, blockedAt, expiresAt);

        BlockedIp saved = blockedIpJdbcDao.upsertBlock(candidate);
        clearAllWindows(orgId, ipAddress);
        return saved;
    }

    public BlockedIp manualBlockIp(User actor, String ipAddress, String reason, Long durationMs)
            throws UnauthorizedRoleException, InvalidDataException, DatabaseException {
        authService.requireRole(actor, "admin");
        if (ipAddress == null || ipAddress.trim().isEmpty()) {
            throw new InvalidDataException("IP address cannot be empty.");
        }
        String effectiveReason = reason != null && !reason.trim().isEmpty()
                ? reason.trim()
                : "Manual admin block";
        return blockIp(actor.getOrgId(), ipAddress.trim(), effectiveReason, durationMs);
    }

    public List<BlockedIp> listBlockedIps(User actor) throws UnauthorizedRoleException, DatabaseException {
        authService.requireRole(actor, "admin");
        return listActiveBlockedIpsInternal(actor.getOrgId());
    }

    public synchronized List<BlockedIp> listActiveBlockedIpsInternal(int orgId) throws DatabaseException {
        return blockedIpJdbcDao.findActiveByOrg(orgId);
    }

    public long countActiveBlockedIps(int orgId) throws DatabaseException {
        return listActiveBlockedIpsInternal(orgId).size();
    }

    public synchronized BlockedIp unblockIp(User actor, int blockId)
            throws UnauthorizedRoleException, EntityNotFoundException, DatabaseException {
        authService.requireRole(actor, "admin");
        Optional<BlockedIp> removedOpt = blockedIpJdbcDao.deleteById(actor.getOrgId(), blockId);
        if (removedOpt.isEmpty()) {
            throw new EntityNotFoundException("Blocked IP", String.valueOf(blockId));
        }
        BlockedIp removed = removedOpt.get();
        clearAllWindows(actor.getOrgId(), removed.getIpAddress());
        return removed;
    }

    public synchronized int purgeExpired() throws DatabaseException {
        long now = System.currentTimeMillis();
        failedLogins.sweep(now);
        requestRate.sweep(now);
        attackStrikes.sweep(now);
        return blockedIpJdbcDao.purgeExpired();
    }

    public int getLoginFailMax() {
        return loginFailMax;
    }

    public int getRateLimitMax() {
        return rateLimitMax;
    }

    public int getAttackStrikeMax() {
        return attackStrikeMax;
    }

    public long getBlockDurationMs() {
        return blockDurationMs;
    }

    private String keyOf(int orgId, String ipAddress) {
        return orgId + ":" + ipAddress;
    }
}
