package com.threatgate.exception;

import java.io.Serial;
import java.sql.Timestamp;

/**
 * Consolidated custom checked exception hierarchy for ThreatGate.
 */
public class ThreatGateException extends Exception {
    @Serial
    private static final long serialVersionUID = 1L;

    public ThreatGateException(String message) {
        super(message);
    }

    public ThreatGateException(String message, Throwable cause) {
        super(message, cause);
    }

    public static class AuthenticationException extends ThreatGateException {
        @Serial
        private static final long serialVersionUID = 1L;

        public AuthenticationException(String message) {
            super(message);
        }

        public AuthenticationException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    public static class DatabaseException extends ThreatGateException {
        @Serial
        private static final long serialVersionUID = 1L;

        public DatabaseException(String message) {
            super(message);
        }

        public DatabaseException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    public static class EntityNotFoundException extends ThreatGateException {
        @Serial
        private static final long serialVersionUID = 1L;

        private final String entityType;
        private final String identifier;

        public EntityNotFoundException(String message) {
            super(message);
            this.entityType = "";
            this.identifier = "";
        }

        public EntityNotFoundException(String entityType, String identifier) {
            super(String.format("%s '%s' not found.", entityType, identifier));
            this.entityType = entityType;
            this.identifier = identifier;
        }

        public String getEntityType() {
            return entityType;
        }

        public String getIdentifier() {
            return identifier;
        }
    }

    public static class InvalidDataException extends ThreatGateException {
        @Serial
        private static final long serialVersionUID = 1L;

        public InvalidDataException(String message) {
            super(message);
        }

        public InvalidDataException(String message, Throwable cause) {
            super(message, cause);
        }
    }

    public static class IpBlockedException extends ThreatGateException {
        @Serial
        private static final long serialVersionUID = 1L;

        private final String ipAddress;
        private final String reason;
        private final Timestamp expiresAt;

        public IpBlockedException(String ipAddress, String reason, Timestamp expiresAt) {
            super(String.format("Access blocked for IP '%s': %s", ipAddress, reason != null ? reason : "policy"));
            this.ipAddress = ipAddress;
            this.reason = reason;
            this.expiresAt = expiresAt;
        }

        public String getIpAddress() {
            return ipAddress;
        }

        public String getReason() {
            return reason;
        }

        public Timestamp getExpiresAt() {
            return expiresAt;
        }
    }

    public static class UnauthorizedRoleException extends ThreatGateException {
        @Serial
        private static final long serialVersionUID = 1L;

        private final String requiredRole;
        private final String actualRole;

        public UnauthorizedRoleException(String message) {
            super(message);
            this.requiredRole = "";
            this.actualRole = "";
        }

        public UnauthorizedRoleException(String requiredRole, String actualRole) {
            super(String.format("Forbidden: requires '%s' role, current role is '%s'.",
                    requiredRole,
                    actualRole != null ? actualRole : "none"));
            this.requiredRole = requiredRole;
            this.actualRole = actualRole != null ? actualRole : "none";
        }

        public String getRequiredRole() {
            return requiredRole;
        }

        public String getActualRole() {
            return actualRole;
        }
    }
}
