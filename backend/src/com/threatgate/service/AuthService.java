package com.threatgate.service;

import com.threatgate.db.UserJdbcDao;
import com.threatgate.exception.AuthenticationException;
import com.threatgate.exception.DatabaseException;
import com.threatgate.exception.InvalidDataException;
import com.threatgate.exception.UnauthorizedRoleException;
import com.threatgate.model.User;
import java.sql.Timestamp;
import java.util.List;
import java.util.Optional;

public class AuthService {
    public static final String DEFAULT_ADMIN_EMAIL = "admin@threatgate.dev";
    public static final String DEFAULT_ADMIN_PASSWORD = "Admin123!";
    public static final String DEFAULT_VIEWER_EMAIL = "viewer@threatgate.dev";
    public static final String DEFAULT_VIEWER_PASSWORD = "Viewer123!";

    private final UserJdbcDao userJdbcDao;

    public AuthService(UserJdbcDao userJdbcDao) {
        this.userJdbcDao = userJdbcDao;
    }

    public User login(String email, String password) throws AuthenticationException, DatabaseException {
        if (email == null || email.trim().isEmpty() || password == null || password.isEmpty()) {
            throw new AuthenticationException("Email and password are required.");
        }
        String normalizedEmail = email.trim().toLowerCase();
        Optional<User> userOpt = userJdbcDao.findByEmail(normalizedEmail);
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
        return userJdbcDao.create(new User(0, orgId, normalizedEmail, hash, "viewer", now));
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
        return userJdbcDao.findAllByOrg(actor.getOrgId());
    }
}
