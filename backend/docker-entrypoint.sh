#!/usr/bin/env bash
set -e

cat > db.properties <<EOF
db.driver=com.mysql.cj.jdbc.Driver
db.url=${DB_URL}
db.serverUrl=${DB_SERVER_URL:-}
db.name=${DB_NAME:-railway}
db.user=${DB_USER}
db.password=${DB_PASSWORD}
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
