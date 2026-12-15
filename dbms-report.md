# Database Management System — ThreatGate Project Report

> **Course:** Database Management System — Semester-III (Batch-2025)  
> **Project:** **ThreatGate – Web Application Firewall & Threat Console**  
> **Subtitle:** A Full-Stack Java & React Web Application Firewall integrated with MySQL  
> **Department:** Department of Computer Science and Engineering, Chitkara University Institute of Engineering & Technology, Chitkara University, Punjab  
> **Supervised By:** `[Supervisor Name]`  
> **Submitted By:** Krishna Walia, `[Roll Number]`  
> **Print-Ready Report:** [docs/ThreatGate_DBMS_Report.pdf](docs/ThreatGate_DBMS_Report.pdf) · [HTML Source](docs/ThreatGate_DBMS_Report.html)

---

## Table Of Contents

| S.No | Contents | Page No. |
| :--- | :--- | :---: |
| **1.** | **Introduction** | **3-4** |
| 1.1 | About the Project | 3 |
| 1.2 | Objective | 3 |
| 1.3 | Modules of the Portal | 3 |
| 1.4 | Technology Stack | 4 |
| 1.5 | Role of DBMS in ThreatGate | 4 |
| **2.** | **E-R Diagram** | **5-8** |
| 2.1 | Basic Terms | 5 |
| 2.2 | Symbols Used in the ER Diagram | 6 |
| 2.3 | ER Diagram of ThreatGate | 7 |
| 2.4 | Relationships | 8 |
| **3.** | **Database Schema** | **9-14** |
| 3.1 | Tables, Attributes and Keys | 9 |
| 3.2 | SQL Statements for Creating the Database | 10-11 |
| 3.3 | Table Structures in MySQL | 12-14 |
| **4.** | **Use Cases (Problem Statements)** | **15-24** |
| 4.1 | Create Organization Tenant | 15 |
| 4.2 | User Registration (Viewer Account) | 15 |
| 4.3 | User Login Authentication | 16 |
| 4.4 | View Users by Organization and Role | 16 |
| 4.5 | Add Custom OWASP Detection Rule | 17 |
| 4.6 | List Active Detection Rules by Weight | 17 |
| 4.7 | Update Rule Weight and Active Status | 18 |
| 4.8 | Delete a Custom Detection Rule | 18 |
| 4.9 | Log Inspected HTTP Request Decision | 19 |
| 4.10 | Live Feed: Filter and Paginate Blocked Requests | 19 |
| 4.11 | Attack Analytics: Breakdown by Category and Risk | 20 |
| 4.12 | Dashboard Metrics: Total Traffic and Block Rate Percentage | 20 |
| 4.13 | Top Malicious Source IPs | 21 |
| 4.14 | Block Malicious IP Address (Manual & Temporary Ban) | 21 |
| 4.15 | View Active Blocked IPs and Purge Expired Bans | 22 |
| 4.16 | Correlate Attack Logs with Matched Rules (INNER JOIN) | 23 |
| 4.17 | Organization Security Dashboard Summary (Multi-Table LEFT JOIN) | 24 |

---

## 1. Introduction

### 1.1 About the Project

ThreatGate is a full-stack Web Application Firewall (WAF) and Security Operations Threat Console designed to protect web applications from common HTTP attacks in real time. Instead of relying on scattered log files or hardcoded security filters, ThreatGate evaluates incoming HTTP requests against database-stored OWASP Core Rule Set (CRS) patterns, tracks repeat offenders across sliding time windows, and records every inspection decision in a centralized relational database.

The backend engine is implemented in Core Java (JDBC + pure JDK HTTP Server) with both an interactive command-line administration console and a REST API consumed by a React.js security dashboard. All persistent application data — tenants, users, OWASP detection rules, request audit logs, and blocked IP addresses — is stored in a MySQL 8.0 database named `threatgate`.

### 1.2 Objective

The primary objective of ThreatGate is to provide an auditable, rules-as-data firewall layer that detects SQL Injection (SQLi), Cross-Site Scripting (XSS), Path Traversal, OS Command Injection, and Brute-Force / Rate-Limit abuse while maintaining complete visibility for administrators. From a Database Management System (DBMS) perspective, the project demonstrates how multi-tenant isolation, foreign-key referential integrity, indexed time-series logging, and analytical SQL queries power a production-style cybersecurity platform.

### 1.3 Modules of the Portal

*Table 1: Modules of ThreatGate*

| Module | Functionality |
| :--- | :--- |
| Multi-Tenant Organizations | Isolates security rules, traffic logs, and IP bans per organization (`org_id`). |
| Role-Based Authentication | Authenticates Admin and Viewer accounts using salted SHA-256 password hashes. |
| OWASP CRS Rules Engine | Manages dynamic regex detection rules, weights, and active status flags in MySQL. |
| Single Request Inspector | Evaluates HTTP method, path, body, headers, and IP to compute cumulative risk score. |
| Live Attack Feed | Streams and filters allowed and blocked HTTP traffic with search and pagination. |
| Threat Analytics Dashboard | Computes total traffic, block rate percentage, category breakdown, and top attacker IPs. |
| Blocked IPs Manager | Enforces automatic sliding-window temporary bans and manual permanent IP blocks. |
| Try Mode Traffic Simulator | Dispatches concurrent simulated attack and benign requests to demonstrate live telemetry. |
| CLI Administration Console | Provides menu-driven sign-in, request testing, and demo execution over JDBC. |
| Audit Export Module | Exports filtered live attack logs and detection rules to CSV and JSON formats. |

### 1.4 Technology Stack

*Table 2: Technologies used in ThreatGate*

| Technology | Purpose |
| :--- | :--- |
| HTML5 & CSS3 | Semantic layout structure, dark-mode styling, and responsive dashboard UI |
| JavaScript (ES6+) | Frontend state logic, input validation, debounced search, and Fetch API calls |
| React.js (Vite) | Component-based SOC Threat Console with React Router and Context API |
| Java 21 & Pure JDK HTTP | WAF inspection pipeline, OWASP CRS matcher, CLI console, and REST API server |
| JDBC (Connector/J 8.4) | Secure parameterized database communication using `PreparedStatement` |
| MySQL 8.0 | Relational database management system using InnoDB storage engine |
| SQL | DDL schema creation, DML persistence, JOIN correlation, and threat analytics |

### 1.5 Role of DBMS in ThreatGate

The MySQL database acts as the persistent backbone of ThreatGate. Rather than keeping firewall rules in memory or writing unstructured log lines to text files, the relational database ensures data consistency, concurrent read/write safety, and fast analytical reporting. The following DBMS concepts are implemented across the project:

- Database and table creation using DDL commands (`CREATE DATABASE`, `CREATE TABLE`, constraints, and secondary indexes).
- Primary keys (`AUTO_INCREMENT` surrogate IDs) and unique constraints (`users.email` and composite `blocked_ips(org_id, ip_address)`) to prevent duplicate identities or duplicate IP bans.
- Foreign keys with explicit referential actions (`ON DELETE CASCADE` for tenant cleanup and `ON DELETE SET NULL` to retain audit logs when a rule is removed).
- Data insertion, live rule updates, and expired ban cleanup using DML commands (`INSERT`, `UPDATE`, `DELETE`).
- Analytical retrieval using `SELECT` queries, aggregate functions (`COUNT`, `SUM`, `AVG`, `MAX`), `GROUP BY`, `HAVING`, and multi-table `JOIN` operations.
- Direct connectivity from the Java CLI and Web API server to MySQL 8.0 via JDBC parameterized queries.

---

## 2. E-R Diagram

### 2.1 Basic Terms

*Table 3: Basic ER and database terms*

| S. No. | Term | One-Line Explanation |
| :---: | :--- | :--- |
| 1 | Entity | A real-world object or concept (e.g., `ORGS`, `RULES`, `ATTACK_LOGS`) about which data is stored. |
| 2 | Strong Entity | An entity that has its own primary key and can exist independently (all 5 tables in ThreatGate). |
| 3 | Weak Entity | An entity that depends on another entity for identification and lacks its own independent key. |
| 4 | Attribute | A property or characteristic that describes an entity (e.g., `email`, `ip_address`, `risk_score`). |
| 5 | Primary Key (PK) | A unique attribute that identifies each record in a table (e.g., `id`). |
| 6 | Foreign Key (FK) | An attribute referencing the primary key of another table to link entities (e.g., `org_id`, `matched_rule_id`). |
| 7 | Relationship | An association between two entities (e.g., an Organization owns Detection Rules via `OWNS_RULES`). |
| 8 | Cardinality | Specifies how many instances of one entity relate to another (e.g., `1:1`, `1:N`, `N:M`). |
| 9 | ER Diagram | A graphical representation of entities, attributes, keys, and relationships in a database. |
| 10 | Schema | The logical blueprint of the database defining tables, data types, keys, and constraints. |

### 2.2 Symbols Used in the ER Diagram

| S. No. | Symbol / Shape | Name | Meaning / Use | Example (in ThreatGate) |
| :---: | :--- | :--- | :--- | :--- |
| 1. | Rectangle | Strong Entity | Independent table with its own primary key | `ORGS` |
| 2. | Double Rectangle | Weak Entity | Entity dependent on another entity for existence | *(Not used in this project)* |
| 3. | Diamond | Relationship | Association between two or more entities | `OWNS_RULES` |
| 4. | Double Diamond | Identifying Relationship | Identifying link used with a weak entity | *(Not used in this project)* |
| 5. | Oval | Attribute | Property that describes an entity | `email` |
| 6. | Underlined Oval | Primary Key Attribute | Unique attribute identifying each row | `id` |
| 7. | Dashed Oval | Derived Attribute | Computed dynamically from stored attributes | *(e.g., block rate %)* |
| 8. | `1 —— N` | Cardinality Notation | Mapping ratio between related entities | `1 : N` (One-to-Many) |

*Figure 1: Symbols and notations used in the ThreatGate ER diagram*

### 2.3 ER Diagram of ThreatGate

The ER diagram of ThreatGate models five strong entities: **ORGS**, **USERS**, **RULES**, **ATTACK_LOGS**, and **BLOCKED_IPS**. **ORGS** serves as the central tenant entity, and the remaining four entities connect to it through the foreign key `org_id` with one-to-many (`1:N`) cardinality. Additionally, **RULES** maintains an optional `1:N` relationship with **ATTACK_LOGS** through the nullable foreign key `matched_rule_id`.

```mermaid
erDiagram
    ORGS ||--o{ USERS : HAS_USERS
    ORGS ||--o{ RULES : OWNS_RULES
    ORGS ||--o{ ATTACK_LOGS : HAS_LOGS
    ORGS ||--o{ BLOCKED_IPS : HAS_BLOCKS
    RULES |o--o{ ATTACK_LOGS : MATCHES

    ORGS {
        int id PK
        varchar name
        datetime created_at
    }
    USERS {
        int id PK
        int org_id FK
        varchar email UK
        varchar password_hash
        enum role
        datetime created_at
    }
    RULES {
        int id PK
        int org_id FK
        enum category
        text pattern
        int weight
        boolean is_active
        varchar description
        datetime created_at
    }
    ATTACK_LOGS {
        bigint id PK
        int org_id FK
        int matched_rule_id FK
        varchar ip_address
        varchar method
        varchar path
        enum category
        int risk_score
        enum action
        varchar user_agent
        datetime created_at
    }
    BLOCKED_IPS {
        int id PK
        int org_id FK
        varchar ip_address UK
        varchar reason
        datetime blocked_at
        datetime expires_at
    }
```

*Figure 2: ER diagram of ThreatGate (Chen-notation SVG diagram available in [ThreatGate_DBMS_Report.pdf](docs/ThreatGate_DBMS_Report.pdf))*

### 2.4 Relationships

*Table 4: Relationships in the ThreatGate ER diagram*

| S. No. | Relationship | Entities Involved | Cardinality | Description |
| :---: | :--- | :--- | :---: | :--- |
| 1 | `HAS_USERS` | `ORGS` – `USERS` | `1 : N` | One organization can have multiple user accounts (admin or viewer), but each user belongs to exactly one organization (`ON DELETE CASCADE`). |
| 2 | `OWNS_RULES` | `ORGS` – `RULES` | `1 : N` | One organization configures and owns multiple OWASP detection rules, while each rule belongs to one organization (`ON DELETE CASCADE`). |
| 3 | `HAS_LOGS` | `ORGS` – `ATTACK_LOGS` | `1 : N` | One organization records many inspected HTTP request logs over time, and each log entry belongs to one organization (`ON DELETE CASCADE`). |
| 4 | `HAS_BLOCKS` | `ORGS` – `BLOCKED_IPS` | `1 : N` | One organization enforces zero or more active IP bans (automatic or manual), each scoped uniquely by `(org_id, ip_address)`. |
| 5 | `MATCHES` | `RULES` – `ATTACK_LOGS` | `1 : N` | One detection rule can match many logged attack requests; allowed traffic or brute-force blocks leave `matched_rule_id` as `NULL` (`ON DELETE SET NULL`). |

**Summary:** Total entities: 5; total relationships: 5; type of relationships: One-to-Many (1:N); main parent entity: **ORGS**. No weak entities are used in this project because every table defines its own surrogate `AUTO_INCREMENT` primary key (`id`).

---

## 3. Database Schema

### 3.1 Tables, Attributes and Keys

*Table 5: Database schema of ThreatGate*

| S. No. | Table Name | Attributes (with Data Type) | Key(s) | Purpose |
| :---: | :--- | :--- | :--- | :--- |
| 1 | **ORGS** | `id (INT)`, `name (VARCHAR(120))`, `created_at (DATETIME, default CURRENT_TIMESTAMP)` | PK: `id` | Defines organization tenant boundaries so each customer's data remains isolated. |
| 2 | **USERS** | `id (INT)`, `org_id (INT)`, `email (VARCHAR(190))`, `password_hash (VARCHAR(100))`, `role (ENUM: admin, viewer; default viewer)`, `created_at (DATETIME, default CURRENT_TIMESTAMP)` | PK: `id`; UQ: `email`; FK: `org_id` → `ORGS(id)` | Stores authenticated admin and read-only viewer accounts per organization. |
| 3 | **RULES** | `id (INT)`, `org_id (INT)`, `category (ENUM: sqli, xss, path_traversal, other)`, `pattern (TEXT)`, `weight (INT, default 10)`, `is_active (BOOLEAN / TINYINT(1), default 1)`, `description (VARCHAR(255))`, `created_at (DATETIME)` | PK: `id`; FK: `org_id` → `ORGS(id)` | Stores dynamic OWASP CRS and custom regex rules with scoring weights. |
| 4 | **ATTACK_LOGS** | `id (BIGINT)`, `org_id (INT)`, `ip_address (VARCHAR(45))`, `method (VARCHAR(10))`, `path (VARCHAR(2048))`, `category (ENUM: sqli, xss, path_traversal, brute_force, none)`, `risk_score (INT, default 0)`, `action (ENUM: allowed, blocked)`, `matched_rule_id (INT NULL)`, `user_agent (VARCHAR(512))`, `created_at (DATETIME)` | PK: `id`; FK: `org_id` → `ORGS(id)`, `matched_rule_id` → `RULES(id)`; IDX: `(org_id, created_at)`, `ip_address` | Records every inspected HTTP request (both allowed and blocked) for audit and analytics. |
| 5 | **BLOCKED_IPS** | `id (INT)`, `org_id (INT)`, `ip_address (VARCHAR(45))`, `reason (VARCHAR(255))`, `blocked_at (DATETIME, default CURRENT_TIMESTAMP)`, `expires_at (DATETIME NULL)` | PK: `id`; UQ: `(org_id, ip_address)`; FK: `org_id` → `ORGS(id)` | Maintains active temporary and permanent (`NULL` expiry) IP address bans. |

### 3.2 SQL Statements for Creating the Database

```sql
CREATE DATABASE IF NOT EXISTS threatgate
  CHARACTER SET utf8mb4 COLLATE utf8mb4_unicode_ci;

USE threatgate;

CREATE TABLE IF NOT EXISTS orgs (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  name        VARCHAR(120) NOT NULL,
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS users (
  id            INT AUTO_INCREMENT PRIMARY KEY,
  org_id        INT NOT NULL,
  email         VARCHAR(190) NOT NULL UNIQUE,
  password_hash VARCHAR(100) NOT NULL,
  role          ENUM('admin', 'viewer') NOT NULL DEFAULT 'viewer',
  created_at    DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_users_org FOREIGN KEY (org_id) REFERENCES orgs(id)
    ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS rules (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  org_id      INT NOT NULL,
  category    ENUM('sqli', 'xss', 'path_traversal', 'other') NOT NULL,
  pattern     TEXT NOT NULL,
  weight      INT NOT NULL DEFAULT 10,
  is_active   BOOLEAN NOT NULL DEFAULT TRUE,
  description VARCHAR(255),
  created_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_rules_org FOREIGN KEY (org_id) REFERENCES orgs(id)
    ON DELETE CASCADE
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS attack_logs (
  id              BIGINT AUTO_INCREMENT PRIMARY KEY,
  org_id          INT NOT NULL,
  ip_address      VARCHAR(45) NOT NULL,
  method          VARCHAR(10) NOT NULL,
  path            VARCHAR(2048) NOT NULL,
  category        ENUM('sqli', 'xss', 'path_traversal', 'brute_force', 'none') NOT NULL,
  risk_score      INT NOT NULL DEFAULT 0,
  action          ENUM('allowed', 'blocked') NOT NULL,
  matched_rule_id INT NULL,
  user_agent      VARCHAR(512),
  created_at      DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  CONSTRAINT fk_logs_org FOREIGN KEY (org_id) REFERENCES orgs(id)
    ON DELETE CASCADE,
  CONSTRAINT fk_logs_rule FOREIGN KEY (matched_rule_id) REFERENCES rules(id)
    ON DELETE SET NULL,
  INDEX idx_logs_org_created (org_id, created_at),
  INDEX idx_logs_ip (ip_address)
) ENGINE=InnoDB;

CREATE TABLE IF NOT EXISTS blocked_ips (
  id          INT AUTO_INCREMENT PRIMARY KEY,
  org_id      INT NOT NULL,
  ip_address  VARCHAR(45) NOT NULL,
  reason      VARCHAR(255),
  blocked_at  DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
  expires_at  DATETIME NULL,
  CONSTRAINT fk_blocked_org FOREIGN KEY (org_id) REFERENCES orgs(id)
    ON DELETE CASCADE,
  UNIQUE KEY uniq_org_ip (org_id, ip_address)
) ENGINE=InnoDB;
```

### 3.3 Table Structures in MySQL

#### `SHOW TABLES;` (*Figure 3: Tables present in the `threatgate` database*)

| Tables_in_threatgate |
| :--- |
| `attack_logs` |
| `blocked_ips` |
| `orgs` |
| `rules` |
| `users` |

#### `DESCRIBE orgs;` (*Figure 4: Structure of the `ORGS` table*)

| Field | Type | Null | Key | Default | Extra |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `id` | `int` | `NO` | `PRI` | `NULL` | `auto_increment` |
| `name` | `varchar(120)` | `NO` | | `NULL` | |
| `created_at` | `datetime` | `NO` | | `CURRENT_TIMESTAMP` | `DEFAULT_GENERATED` |

#### `DESCRIBE users;` (*Figure 5: Structure of the `USERS` table*)

| Field | Type | Null | Key | Default | Extra |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `id` | `int` | `NO` | `PRI` | `NULL` | `auto_increment` |
| `org_id` | `int` | `NO` | `MUL` | `NULL` | |
| `email` | `varchar(190)` | `NO` | `UNI` | `NULL` | |
| `password_hash` | `varchar(100)` | `NO` | | `NULL` | |
| `role` | `enum('admin','viewer')` | `NO` | | `viewer` | |
| `created_at` | `datetime` | `NO` | | `CURRENT_TIMESTAMP` | `DEFAULT_GENERATED` |

#### `DESCRIBE rules;` (*Figure 6: Structure of the `RULES` table*)

| Field | Type | Null | Key | Default | Extra |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `id` | `int` | `NO` | `PRI` | `NULL` | `auto_increment` |
| `org_id` | `int` | `NO` | `MUL` | `NULL` | |
| `category` | `enum('sqli','xss','path_traversal','other')` | `NO` | | `NULL` | |
| `pattern` | `text` | `NO` | | `NULL` | |
| `weight` | `int` | `NO` | | `10` | |
| `is_active` | `tinyint(1)` | `NO` | | `1` | |
| `description` | `varchar(255)` | `YES` | | `NULL` | |
| `created_at` | `datetime` | `NO` | | `CURRENT_TIMESTAMP` | `DEFAULT_GENERATED` |

#### `DESCRIBE attack_logs;` (*Figure 7: Structure of the `ATTACK_LOGS` table*)

| Field | Type | Null | Key | Default | Extra |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `id` | `bigint` | `NO` | `PRI` | `NULL` | `auto_increment` |
| `org_id` | `int` | `NO` | `MUL` | `NULL` | |
| `ip_address` | `varchar(45)` | `NO` | `MUL` | `NULL` | |
| `method` | `varchar(10)` | `NO` | | `NULL` | |
| `path` | `varchar(2048)` | `NO` | | `NULL` | |
| `category` | `enum('sqli','xss','path_traversal','brute_force','none')` | `NO` | | `NULL` | |
| `risk_score` | `int` | `NO` | | `0` | |
| `action` | `enum('allowed','blocked')` | `NO` | | `NULL` | |
| `matched_rule_id` | `int` | `YES` | `MUL` | `NULL` | |
| `user_agent` | `varchar(512)` | `YES` | | `NULL` | |
| `created_at` | `datetime` | `NO` | | `CURRENT_TIMESTAMP` | `DEFAULT_GENERATED` |

#### `DESCRIBE blocked_ips;` (*Figure 8: Structure of the `BLOCKED_IPS` table*)

| Field | Type | Null | Key | Default | Extra |
| :--- | :--- | :--- | :--- | :--- | :--- |
| `id` | `int` | `NO` | `PRI` | `NULL` | `auto_increment` |
| `org_id` | `int` | `NO` | `MUL` | `NULL` | |
| `ip_address` | `varchar(45)` | `NO` | | `NULL` | |
| `reason` | `varchar(255)` | `YES` | | `NULL` | |
| `blocked_at` | `datetime` | `NO` | | `CURRENT_TIMESTAMP` | `DEFAULT_GENERATED` |
| `expires_at` | `datetime` | `YES` | | `NULL` | |

---

## 4. Use Cases (Problem Statements)

### 4.1 Create Organization Tenant

**Problem Statement:** Register a new organization tenant workspace in the database.

```sql
INSERT INTO orgs (name)
VALUES ('Acme FinTech');

SELECT id, name, created_at
FROM orgs
ORDER BY id ASC;
```

| id | name | created_at |
| :--- | :--- | :--- |
| 1 | Demo Org | 2026-11-25 15:43:07 |
| 2 | Acme FinTech | 2026-12-15 16:30:12 |

### 4.2 User Registration (Viewer Account)

**Problem Statement:** Register a new read-only viewer account linked to an existing organization.

```sql
INSERT INTO users (org_id, email, password_hash, role)
VALUES (1, 'analyst@threatgate.dev', '<salted_sha256_hash>', 'viewer');

SELECT id, org_id, email, role, created_at
FROM users
WHERE email = 'analyst@threatgate.dev';
```

| id | org_id | email | role | created_at |
| :--- | :--- | :--- | :--- | :--- |
| 3 | 1 | analyst@threatgate.dev | viewer | 2026-12-15 16:31:05 |

### 4.3 User Login Authentication

**Problem Statement:** Fetch a user's stored password hash and role using the email entered at sign-in.

```sql
SELECT id, org_id, email, LEFT(password_hash, 24) AS hash_preview, role
FROM users
WHERE email = 'admin@threatgate.dev';
```

| id | org_id | email | hash_preview | role |
| :--- | :--- | :--- | :--- | :--- |
| 1 | 1 | admin@threatgate.dev | `b0EPQN3jE4nk1/97eYGXPQ==` | admin |

### 4.4 View Users by Organization and Role

**Problem Statement:** List all registered accounts belonging to an organization sorted by privilege role and email.

```sql
SELECT id, email, role, created_at
FROM users
WHERE org_id = 1
ORDER BY role ASC, email ASC;
```

| id | email | role | created_at |
| :--- | :--- | :--- | :--- |
| 1 | admin@threatgate.dev | admin | 2026-11-25 15:43:07 |
| 3 | analyst@threatgate.dev | viewer | 2026-12-15 16:31:05 |
| 2 | viewer@threatgate.dev | viewer | 2026-11-25 15:43:07 |

### 4.5 Add Custom OWASP Detection Rule

**Problem Statement:** Insert a custom regular-expression rule to detect SQL stacked queries with a high severity weight.

```sql
INSERT INTO rules (org_id, category, pattern, weight, is_active, description)
VALUES (1, 'sqli', ';\\s*drop\\s+(?:table|database)', 85, TRUE,
        'Custom rule: Block stacked DROP TABLE/DATABASE commands');

SELECT id, category, weight, is_active, description
FROM rules
WHERE org_id = 1 AND category = 'sqli'
ORDER BY id DESC
LIMIT 2;
```

| id | category | weight | is_active | description |
| :--- | :--- | :--- | :--- | :--- |
| 43 | sqli | 85 | 1 | Custom rule: Block stacked DROP TABLE/DATABASE commands |
| 29 | sqli | 75 | 1 | [CRS 942290] SQL HAVING/ORDER BY enumeration or xp_cmdshell |

### 4.6 List Active Detection Rules by Weight

**Problem Statement:** Retrieve the highest-priority active firewall rules evaluated first by the inspection engine.

```sql
SELECT id, category, weight, is_active, LEFT(description, 52) AS description
FROM rules
WHERE org_id = 1 AND is_active = TRUE
ORDER BY weight DESC, id ASC
LIMIT 6;
```

| id | category | weight | is_active | description |
| :--- | :--- | :--- | :--- | :--- |
| 5 | sqli | 85 | 1 | [CRS 942260] Stacked SQL query - ; DROP TABLE / DELETE |
| 19 | path_traversal | 85 | 1 | [CRS 930110] OS restricted files - /etc/passwd, win.ini |
| 23 | other | 85 | 1 | [CRS 932100] Unix OS command injection (; cat, \| whoami) |
| 24 | other | 85 | 1 | [CRS 932110] Windows cmd / PowerShell command injection |
| 1 | sqli | 80 | 1 | [CRS 942200] UNION SELECT - appends attacker query |
| 6 | sqli | 80 | 1 | [CRS 942270] Time-based blind SQLi - SLEEP()/BENCHMARK() |

### 4.7 Update Rule Weight and Active Status

**Problem Statement:** Tune a detection rule's risk weight and temporarily toggle its active state without deleting it.

```sql
UPDATE rules
SET weight = 90, is_active = FALSE
WHERE id = 43 AND org_id = 1;

SELECT id, category, weight, is_active, description
FROM rules
WHERE id = 43 AND org_id = 1;
```

| id | category | weight | is_active | description |
| :--- | :--- | :--- | :--- | :--- |
| 43 | sqli | 90 | 0 | Custom rule: Block stacked DROP TABLE/DATABASE commands |

### 4.8 Delete a Custom Detection Rule

**Problem Statement:** Remove an obsolete custom rule from an organization while verifying the remaining active rule count.

```sql
DELETE FROM rules
WHERE id = 43 AND org_id = 1;

SELECT COUNT(*) AS remaining_rules,
       SUM(CASE WHEN is_active = TRUE THEN 1 ELSE 0 END) AS active_rules
FROM rules
WHERE org_id = 1;
```

| remaining_rules | active_rules |
| :--- | :--- |
| 33 | 33 |

### 4.9 Log Inspected HTTP Request Decision

**Problem Statement:** Record both blocked exploit attempts and benign allowed traffic into the firewall audit log.

```sql
INSERT INTO attack_logs
  (org_id, ip_address, method, path, category, risk_score, action, matched_rule_id, user_agent)
VALUES
  (1, '198.51.100.23', 'GET', '/api/users?id=1%20UNION%20SELECT%201,2',
   'sqli', 100, 'blocked', 1, 'sqlmap/1.8'),
  (1, '203.0.113.17', 'GET', '/api/orders?page=2',
   'none', 0, 'allowed', NULL, 'Mozilla/5.0');

SELECT ip_address, method, LEFT(path, 36) AS path_short, category, risk_score, action
FROM attack_logs
ORDER BY id DESC
LIMIT 2;
```

| ip_address | method | path_short | category | risk_score | action |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 198.51.100.23 | GET | `/api/users?id=1%20UNION%20SELECT%201` | sqli | 100 | blocked |
| 203.0.113.17 | GET | `/api/orders?page=2` | none | 0 | allowed |

### 4.10 Live Feed: Filter and Paginate Blocked Requests

**Problem Statement:** Fetch the most recent blocked HTTP requests for an organization using filtering and pagination.

```sql
SELECT id, ip_address, method, path, category, risk_score, action, created_at
FROM attack_logs
WHERE org_id = 1 AND action = 'blocked'
ORDER BY created_at DESC, id DESC
LIMIT 5 OFFSET 0;
```

| id | ip_address | method | path | category | risk_score | action | created_at |
| :--- | :--- | :--- | :--- | :--- | :--- | :--- | :--- |
| 32095 | 192.0.2.99 | GET | `/api/dashboard` | brute_force | 100 | blocked | 2026-12-15 16:20:43 |
| 32094 | 192.0.2.88 | GET | `/api/dashboard` | brute_force | 100 | blocked | 2026-12-15 16:20:43 |
| 32093 | 198.51.100.88 | GET | `/api/dashboard` | brute_force | 100 | blocked | 2026-12-15 16:20:43 |
| 32092 | 198.51.100.77 | GET | `/api/dashboard` | brute_force | 100 | blocked | 2026-12-15 16:20:43 |
| 32091 | 192.0.2.99 | GET | `/api/dashboard` | brute_force | 100 | blocked | 2026-12-15 16:20:43 |

### 4.11 Attack Analytics: Breakdown by Category and Risk

**Problem Statement:** Group request logs by threat category and calculate total count, average risk score, and maximum risk score.

```sql
SELECT category,
       COUNT(*) AS total_hits,
       ROUND(AVG(risk_score), 2) AS avg_risk,
       MAX(risk_score) AS max_risk
FROM attack_logs
WHERE org_id = 1
GROUP BY category
ORDER BY total_hits DESC;
```

| category | total_hits | avg_risk | max_risk |
| :--- | :--- | :--- | :--- |
| none | 14867 | 0.01 | 100 |
| path_traversal | 7026 | 98.58 | 100 |
| sqli | 4525 | 73.61 | 100 |
| xss | 3704 | 99.01 | 100 |
| brute_force | 1973 | 95.39 | 100 |

### 4.12 Dashboard Metrics: Total Traffic and Block Rate Percentage

**Problem Statement:** Compute overall inspected traffic volume, blocked count, allowed count, and overall block rate percentage.

```sql
SELECT COUNT(*) AS total_requests,
       SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) AS blocked_requests,
       SUM(CASE WHEN action = 'allowed' THEN 1 ELSE 0 END) AS allowed_requests,
       ROUND(
         SUM(CASE WHEN action = 'blocked' THEN 1 ELSE 0 END) * 100.0 / COUNT(*), 2
       ) AS block_rate_pct
FROM attack_logs
WHERE org_id = 1;
```

| total_requests | blocked_requests | allowed_requests | block_rate_pct |
| :--- | :--- | :--- | :--- |
| 32095 | 16955 | 15140 | 52.83 |

### 4.13 Top Malicious Source IPs

**Problem Statement:** Identify the top source IP addresses with repeated blocked requests and compute their average risk score.

```sql
SELECT ip_address,
       COUNT(*) AS blocked_count,
       ROUND(AVG(risk_score), 2) AS avg_risk
FROM attack_logs
WHERE org_id = 1 AND action = 'blocked'
GROUP BY ip_address
HAVING blocked_count >= 1000
ORDER BY blocked_count DESC
LIMIT 5;
```

| ip_address | blocked_count | avg_risk |
| :--- | :--- | :--- |
| 198.51.100.23 | 2957 | 93.41 |
| 203.0.113.7 | 2889 | 94.21 |
| 10.0.0.14 | 2837 | 94.09 |
| 192.0.2.44 | 2791 | 93.93 |
| 203.0.113.99 | 2778 | 93.75 |

### 4.14 Block Malicious IP Address (Manual & Temporary Ban)

**Problem Statement:** Insert both an auto-expiring 5-minute ban and a permanent manual block (`expires_at = NULL`) using upsert semantics.

```sql
INSERT INTO blocked_ips (org_id, ip_address, reason, expires_at)
VALUES
  (1, '198.51.100.23', 'Rate-limit strike threshold exceeded',
   DATE_ADD(NOW(), INTERVAL 5 MINUTE)),
  (1, '203.0.113.7',   'Manual admin block: Repeated SQLi probes', NULL)
ON DUPLICATE KEY UPDATE
  reason = VALUES(reason),
  blocked_at = CURRENT_TIMESTAMP,
  expires_at = VALUES(expires_at);
```

| id | org_id | ip_address | reason | expires_at |
| :--- | :--- | :--- | :--- | :--- |
| 1 | 1 | 198.51.100.23 | Rate-limit strike threshold exceeded | 2026-12-15 16:40:10 |
| 2 | 1 | 203.0.113.7 | Manual admin block: Repeated SQLi probes | `NULL` |

### 4.15 View Active Blocked IPs and Purge Expired Bans

**Problem Statement:** Delete expired temporary IP blocks and list only currently active bans with human-readable expiry status.

```sql
DELETE FROM blocked_ips
WHERE org_id = 1
  AND expires_at IS NOT NULL
  AND expires_at <= NOW();

SELECT id,
       ip_address,
       reason,
       blocked_at,
       COALESCE(CAST(expires_at AS CHAR), 'Permanent') AS ban_expiry
FROM blocked_ips
WHERE org_id = 1
  AND (expires_at IS NULL OR expires_at > NOW())
ORDER BY blocked_at DESC;
```

| id | ip_address | reason | blocked_at | ban_expiry |
| :--- | :--- | :--- | :--- | :--- |
| 2 | 203.0.113.7 | Manual admin block: Repeated SQLi probes | 2026-12-15 16:35:10 | Permanent |
| 1 | 198.51.100.23 | Rate-limit strike threshold exceeded | 2026-12-15 16:35:10 | 2026-12-15 16:40:10 |

### 4.16 Correlate Attack Logs with Matched Rules (INNER JOIN)

**Problem Statement:** Join attack logs with detection rules to explain the exact OWASP CRS signature that caused each request block.

```sql
SELECT l.id AS log_id,
       l.ip_address,
       l.category,
       l.risk_score,
       r.id AS rule_id,
       LEFT(r.description, 52) AS matched_rule
FROM attack_logs l
INNER JOIN rules r ON l.matched_rule_id = r.id
WHERE l.org_id = 1 AND l.action = 'blocked'
ORDER BY l.id DESC
LIMIT 5;
```

| log_id | ip_address | category | risk_score | rule_id | matched_rule |
| :--- | :--- | :--- | :--- | :--- | :--- |
| 32073 | 203.0.113.115 | path_traversal | 70 | 20 | [CRS 930120] Restricted dot-files - /.env, /.git/ |
| 32072 | 203.0.113.114 | path_traversal | 70 | 20 | [CRS 930120] Restricted dot-files - /.env, /.git/ |
| 32071 | 203.0.113.113 | path_traversal | 100 | 19 | [CRS 930110] OS restricted files - /etc/passwd, win.ini |
| 32070 | 192.0.2.22 | xss | 100 | 10 | [CRS 941100] `<script>` tag injection |
| 32069 | 192.0.2.21 | sqli | 60 | 9 | [CRS 942130] Weak SQL signal - SELECT ... FROM |

### 4.17 Organization Security Dashboard Summary (Multi-Table LEFT JOIN)

**Problem Statement:** Combine tenant, user, rule, and active block tables using multiple `LEFT JOIN` clauses to generate a high-level security summary per organization.

```sql
SELECT o.id,
       o.name,
       COUNT(DISTINCT u.id) AS total_users,
       COUNT(DISTINCT r.id) AS active_rules,
       COUNT(DISTINCT b.id) AS blocked_ips
FROM orgs o
LEFT JOIN users u ON u.org_id = o.id
LEFT JOIN rules r ON r.org_id = o.id AND r.is_active = TRUE
LEFT JOIN blocked_ips b ON b.org_id = o.id
  AND (b.expires_at IS NULL OR b.expires_at > NOW())
GROUP BY o.id, o.name
ORDER BY o.id ASC;
```

| id | name | total_users | active_rules | blocked_ips |
| :--- | :--- | :--- | :--- | :--- |
| 1 | Demo Org | 3 | 33 | 2 |
| 2 | Acme FinTech | 0 | 0 | 0 |
