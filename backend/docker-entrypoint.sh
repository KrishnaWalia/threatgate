#!/usr/bin/env bash
set -e

RAW_URL="$(printf '%s' "${DB_URL:-${MYSQL_PUBLIC_URL:-}}" | tr -d '\r\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
RAW_SERVER_URL="$(printf '%s' "${DB_SERVER_URL:-}" | tr -d '\r\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
RAW_NAME="$(printf '%s' "${DB_NAME:-railway}" | tr -d '\r\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
RAW_USER="$(printf '%s' "${DB_USER:-root}" | tr -d '\r\n' | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')"
RAW_PASS="$(printf '%s' "${DB_PASSWORD:-}" | tr -d '\r\n')"

if [[ "${RAW_URL}" == mysql://* ]]; then
  STRIPPED="${RAW_URL#mysql://}"
  if [[ "${STRIPPED}" == *@* ]]; then
    CREDS_PART="${STRIPPED%@*}"
    HOST_PART="${STRIPPED#*@}"
    if [[ "${CREDS_PART}" == *:* ]]; then
      RAW_USER="${CREDS_PART%%:*}"
      RAW_PASS="${CREDS_PART#*:}"
    elif [[ -n "${CREDS_PART}" ]]; then
      RAW_USER="${CREDS_PART}"
    fi
  else
    HOST_PART="${STRIPPED}"
  fi
  if [[ "${HOST_PART}" == */* ]]; then
    HOST_PORT="${HOST_PART%%/*}"
    PATH_DB="${HOST_PART#*/}"
    PATH_DB="${PATH_DB%%\?*}"
    if [[ -n "${PATH_DB}" ]]; then
      RAW_NAME="${PATH_DB}"
    fi
  else
    HOST_PORT="${HOST_PART%%\?*}"
  fi
  RAW_URL="jdbc:mysql://${HOST_PORT}/${RAW_NAME}?sslMode=PREFERRED&allowPublicKeyRetrieval=true&serverTimezone=UTC&connectTimeout=15000&socketTimeout=30000"
fi

RAW_URL="${RAW_URL//useSSL=true/sslMode=PREFERRED}"

if [[ -n "${RAW_URL}" && "${RAW_URL}" != *"connectTimeout="* ]]; then
  if [[ "${RAW_URL}" == *"?"* ]]; then
    RAW_URL="${RAW_URL}&connectTimeout=15000&socketTimeout=30000"
  else
    RAW_URL="${RAW_URL}?sslMode=PREFERRED&allowPublicKeyRetrieval=true&serverTimezone=UTC&connectTimeout=15000&socketTimeout=30000"
  fi
fi

LOG_URL="$(printf '%s' "${RAW_URL}" | sed -E 's#(://)[^/@]*@#\1***@#')"
echo "  [STARTUP] Connecting MySQL target: ${LOG_URL} (user=${RAW_USER}, db=${RAW_NAME})"

RAW_PASS="${RAW_PASS//\\/\\\\}"

cat > db.properties <<EOF
db.driver=com.mysql.cj.jdbc.Driver
db.url=${RAW_URL}
db.serverUrl=${RAW_SERVER_URL}
db.name=${RAW_NAME}
db.user=${RAW_USER}
db.password=${RAW_PASS}
waf.orgId=1
waf.blockThreshold=50
waf.loginFailMax=5
waf.loginFailWindowMs=60000
waf.rateLimitMax=100
waf.rateLimitWindowMs=10000
waf.attackStrikeMax=8
waf.attackStrikeWindowMs=60000
waf.blockDurationMs=300000
EOF

exec java -cp "bin:lib/*" com.threatgate.server.WebApiServer
