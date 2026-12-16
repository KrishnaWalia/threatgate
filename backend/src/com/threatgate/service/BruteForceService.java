package com.threatgate.service;

import com.threatgate.db.ThreatGateDao.BlockedIpDao;
import com.threatgate.exception.ThreatGateException.DatabaseException;
import com.threatgate.exception.ThreatGateException.EntityNotFoundException;
import com.threatgate.exception.ThreatGateException.InvalidDataException;
import com.threatgate.exception.ThreatGateException.UnauthorizedRoleException;
import com.threatgate.model.Models.BlockedIp;
import com.threatgate.model.Models.User;
import java.sql.Timestamp;
import java.util.ArrayList;
import java.util.Iterator;
import java.util.LinkedHashMap;
import java.util.List;
import java.util.Map;
import java.util.Optional;
import java.util.regex.Pattern;

/**
 * Sliding-window brute-force, rate-limit, attack-strike auto-blocking, and admin IP ban management.
 */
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

    private final BlockedIpDao blockedIpDao;
    private final AuthService authService;

    public BruteForceService(
            BlockedIpDao blockedIpDao,
            AuthService authService,
            int loginFailMax,
            long loginFailWindowMs,
            int rateLimitMax,
            long rateLimitWindowMs,
            int attackStrikeMax,
            long attackStrikeWindowMs,
            long blockDurationMs) {
        this.blockedIpDao = blockedIpDao;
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
        return blockedIpDao.findActiveByOrgAndIp(orgId, ipAddress);
    }

    public Optional<BlockedIp> trackRequest(int orgId, String ipAddress) throws DatabaseException {
        int count = requestRate.hit(keyOf(orgId, ipAddress));
        if (count > rateLimitMax) {
            String reason = String.format("Rate limit exceeded (%d requests in %ds)",
                    count, requestRate.getWindowMs() / 1000L);
            return Optional.of(blockIp(orgId, ipAddress, reason, blockDurationMs));
        }
        return Optional.empty();
    }

    public Optional<BlockedIp> trackAttack(int orgId, String ipAddress) throws DatabaseException {
        int count = attackStrikes.hit(keyOf(orgId, ipAddress));
        if (count >= attackStrikeMax) {
            String reason = String.format("Repeated attacks (%d malicious requests in %ds)",
                    count, attackStrikes.getWindowMs() / 1000L);
            return Optional.of(blockIp(orgId, ipAddress, reason, blockDurationMs));
        }
        return Optional.empty();
    }

    public Optional<BlockedIp> trackFailedLogin(int orgId, String ipAddress) throws DatabaseException {
        int count = failedLogins.hit(keyOf(orgId, ipAddress));
        if (count >= loginFailMax) {
            String reason = String.format("Brute force: %d failed logins in %ds",
                    count, failedLogins.getWindowMs() / 1000L);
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

        BlockedIp saved = blockedIpDao.upsertBlock(candidate);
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
        return blockedIpDao.findActiveByOrg(orgId);
    }

    public long countActiveBlockedIps(int orgId) throws DatabaseException {
        return listActiveBlockedIpsInternal(orgId).size();
    }

    public synchronized BlockedIp unblockIp(User actor, int blockId)
            throws UnauthorizedRoleException, EntityNotFoundException, DatabaseException {
        authService.requireRole(actor, "admin");
        Optional<BlockedIp> removedOpt = blockedIpDao.deleteById(actor.getOrgId(), blockId);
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
        return blockedIpDao.purgeExpired();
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

    public static final class SlidingWindow {
        private final long windowMs;
        private final Map<String, List<Long>> hits = new LinkedHashMap<>();
        private final Object lock = new Object();

        public SlidingWindow(long windowMs) {
            this.windowMs = Math.max(1L, windowMs);
        }

        public int hit(String key) {
            return hit(key, System.currentTimeMillis());
        }

        public int hit(String key, long nowMillis) {
            long cutoff = nowMillis - windowMs;
            synchronized (lock) {
                List<Long> timestamps = hits.computeIfAbsent(key, k -> new ArrayList<>());
                int dropCount = 0;
                while (dropCount < timestamps.size() && timestamps.get(dropCount) <= cutoff) {
                    dropCount++;
                }
                if (dropCount > 0) {
                    timestamps.subList(0, dropCount).clear();
                }
                timestamps.add(nowMillis);
                return timestamps.size();
            }
        }

        public void reset(String key) {
            synchronized (lock) {
                hits.remove(key);
            }
        }

        public int sweep(long nowMillis) {
            long cutoff = nowMillis - windowMs;
            int removed = 0;
            synchronized (lock) {
                Iterator<Map.Entry<String, List<Long>>> iterator = hits.entrySet().iterator();
                while (iterator.hasNext()) {
                    Map.Entry<String, List<Long>> entry = iterator.next();
                    List<Long> timestamps = entry.getValue();
                    if (timestamps.isEmpty() || timestamps.get(timestamps.size() - 1) <= cutoff) {
                        iterator.remove();
                        removed++;
                    }
                }
            }
            return removed;
        }

        public int getTrackedKeyCount() {
            synchronized (lock) {
                return hits.size();
            }
        }

        public long getWindowMs() {
            return windowMs;
        }
    }
}
