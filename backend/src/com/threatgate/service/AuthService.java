package com.threatgate.service;

import com.threatgate.db.ThreatGateDao.UserDao;
import com.threatgate.exception.ThreatGateException.AuthenticationException;
import com.threatgate.exception.ThreatGateException.DatabaseException;
import com.threatgate.exception.ThreatGateException.InvalidDataException;
import com.threatgate.exception.ThreatGateException.UnauthorizedRoleException;
import com.threatgate.model.Models.User;
import java.nio.charset.StandardCharsets;
import java.security.MessageDigest;
import java.security.NoSuchAlgorithmException;
import java.security.SecureRandom;
import java.sql.Timestamp;
import java.util.Base64;
import java.util.List;
import java.util.Optional;

/**
 * Consolidated authentication, RBAC role guards, and salted SHA-256 password hashing.
 */
public class AuthService {
    public static final String DEFAULT_ADMIN_EMAIL = "admin@threatgate.dev";
    public static final String DEFAULT_ADMIN_PASSWORD = "Admin123!";
    public static final String DEFAULT_VIEWER_EMAIL = "viewer@threatgate.dev";
    public static final String DEFAULT_VIEWER_PASSWORD = "Viewer123!";

    private final UserDao userDao;

    public AuthService(UserDao userDao) {
        this.userDao = userDao;
    }

    public User login(String email, String password) throws AuthenticationException, DatabaseException {
        if (email == null || email.trim().isEmpty() || password == null || password.isEmpty()) {
            throw new AuthenticationException("Email and password are required.");
        }
        String normalizedEmail = email.trim().toLowerCase();
        Optional<User> userOpt = userDao.findByEmail(normalizedEmail);
        if (userOpt.isEmpty() || !PasswordUtil.verifyPassword(password, userOpt.get().getPasswordHash())) {
            throw new AuthenticationException("Invalid email or password.");
        }
        return userOpt.get();
    }

    public synchronized User register(String email, String password, int orgId)
            throws InvalidDataException, DatabaseException {
        if (email == null || !email.trim().matches("^[^@\\s]+@[^@\\s]+\\.[^@\\s]+$")) {
            throw new InvalidDataException("Please provide a valid email address.");
        }
        if (password == null || password.length() < 8) {
            throw new InvalidDataException("Password must be at least 8 characters.");
        }
        if (orgId <= 0) {
            throw new InvalidDataException("Organization ID must be positive.");
        }
        String normalizedEmail = email.trim().toLowerCase();
        String hash = PasswordUtil.hashPassword(password);
        Timestamp now = new Timestamp(System.currentTimeMillis());
        return userDao.create(new User(0, orgId, normalizedEmail, hash, "viewer", now));
    }

    public void requireRole(User actor, String requiredRole) throws UnauthorizedRoleException {
        if (actor == null) {
            throw new UnauthorizedRoleException(requiredRole, "none");
        }
        if (!requiredRole.equalsIgnoreCase(actor.getRole())) {
            throw new UnauthorizedRoleException(requiredRole, actor.getRole());
        }
    }

    public List<User> listUsers(User actor) throws UnauthorizedRoleException, DatabaseException {
        requireRole(actor, "admin");
        return userDao.findAllByOrg(actor.getOrgId());
    }

    public static final class PasswordUtil {
        private static final int SALT_BYTES = 16;
        private static final SecureRandom RANDOM = new SecureRandom();

        private PasswordUtil() {
        }

        public static String hashPassword(String rawPassword) {
            if (rawPassword == null) {
                throw new IllegalArgumentException("Password cannot be null.");
            }
            byte[] salt = new byte[SALT_BYTES];
            RANDOM.nextBytes(salt);
            byte[] digest = sha256(salt, rawPassword.getBytes(StandardCharsets.UTF_8));
            Base64.Encoder encoder = Base64.getEncoder();
            return encoder.encodeToString(salt) + ":" + encoder.encodeToString(digest);
        }

        public static boolean verifyPassword(String rawPassword, String storedHash) {
            if (rawPassword == null || storedHash == null) {
                return false;
            }
            int sep = storedHash.indexOf(':');
            if (sep <= 0 || sep >= storedHash.length() - 1) {
                return false;
            }
            try {
                Base64.Decoder decoder = Base64.getDecoder();
                byte[] salt = decoder.decode(storedHash.substring(0, sep));
                byte[] expectedDigest = decoder.decode(storedHash.substring(sep + 1));
                byte[] candidateDigest = sha256(salt, rawPassword.getBytes(StandardCharsets.UTF_8));
                return MessageDigest.isEqual(expectedDigest, candidateDigest);
            } catch (IllegalArgumentException e) {
                return false;
            }
        }

        private static byte[] sha256(byte[] salt, byte[] passwordBytes) {
            try {
                MessageDigest digest = MessageDigest.getInstance("SHA-256");
                digest.update(salt);
                return digest.digest(passwordBytes);
            } catch (NoSuchAlgorithmException e) {
                throw new IllegalStateException("SHA-256 algorithm unavailable.", e);
            }
        }
    }
}
