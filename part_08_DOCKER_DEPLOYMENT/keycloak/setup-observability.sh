#!/bin/sh
set -eu

REALM="honeypot"
KCADM="/opt/keycloak/bin/kcadm.sh"

admin_password="$(cat /run/secrets/keycloak_admin_password)"
grafana_secret="$(cat /run/secrets/grafana_oauth_client_secret)"
kibana_secret="$(cat /run/secrets/kibana_oauth_client_secret)"
prometheus_secret="$(cat /run/secrets/prometheus_oauth_client_secret)"

echo "Waiting for Keycloak to be fully ready..."
max_attempts=30
attempt=1
while [ "$attempt" -le "$max_attempts" ]; do
  if "$KCADM" config credentials \
    --server http://keycloak:8080 \
    --realm master \
    --user admin \
    --password "$admin_password" >/dev/null 2>&1; then
    echo "Successfully authenticated with Keycloak."
    break
  fi
  echo "Keycloak not ready yet (attempt $attempt/$max_attempts), retrying in 2s..."
  attempt=$((attempt + 1))
  sleep 2
done

if [ "$attempt" -gt "$max_attempts" ]; then
  echo "Failed to connect to Keycloak after $max_attempts attempts."
  exit 1
fi

ensure_role() {
  role_name="$1"
  role_description="$2"
  if "$KCADM" get "roles/$role_name" -r "$REALM" >/dev/null 2>&1; then
    "$KCADM" update "roles/$role_name" -r "$REALM" \
      -s "name=$role_name" -s "description=$role_description" >/dev/null
  else
    "$KCADM" create roles -r "$REALM" \
      -s "name=$role_name" -s "description=$role_description" >/dev/null
  fi
}

ensure_client() {
  client_id="$1"
  client_name="$2"
  client_secret="$3"
  redirect_uri="$4"
  web_origin="$5"
  config_file="/tmp/${client_id}.json"

  cat >"$config_file" <<EOF
{
  "clientId": "$client_id",
  "name": "$client_name",
  "enabled": true,
  "protocol": "openid-connect",
  "publicClient": false,
  "secret": "$client_secret",
  "standardFlowEnabled": true,
  "implicitFlowEnabled": false,
  "directAccessGrantsEnabled": false,
  "serviceAccountsEnabled": false,
  "redirectUris": ["$redirect_uri"],
  "webOrigins": ["$web_origin"],
  "attributes": {"pkce.code.challenge.method": "S256"}
}
EOF

  client_uuid="$(
    "$KCADM" get clients -r "$REALM" -q "clientId=$client_id" |
      sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' |
      head -n 1
  )"
  if [ -n "$client_uuid" ]; then
    "$KCADM" update "clients/$client_uuid" -r "$REALM" -f "$config_file" >/dev/null
  else
    "$KCADM" create clients -r "$REALM" -f "$config_file" >/dev/null
  fi
}

ensure_role "honeypot-viewer" "Read the operations dashboard and Grafana dashboards"
ensure_role "honeypot-analyst" "Investigate events in Dashboard, Grafana and Kibana and export reports"
ensure_role "honeypot-operator" "Operate observability services and edit Grafana dashboards"
ensure_role "honeypot-admin" "Administer all Honeypot SOC monitoring applications"
ensure_role "report-export" "Fine-grained permission to export event reports"

ensure_client \
  "honeypot-grafana" "Honeypot Grafana" "$grafana_secret" \
  "http://127.0.0.1:3000/login/generic_oauth" "http://127.0.0.1:3000"
ensure_client \
  "honeypot-kibana" "Honeypot Kibana Gateway" "$kibana_secret" \
  "http://127.0.0.1:5601/oauth2/callback" "http://127.0.0.1:5601"
ensure_client \
  "honeypot-prometheus" "Honeypot Prometheus Gateway" "$prometheus_secret" \
  "http://127.0.0.1:9090/oauth2/callback" "http://127.0.0.1:9090"

ensure_dashboard_client() {
  client_uuid="$(
    "$KCADM" get clients -r "$REALM" -q "clientId=honeypot-dashboard" |
      sed -n 's/.*"id"[[:space:]]*:[[:space:]]*"\([^"]*\)".*/\1/p' |
      head -n 1
  )"
  if [ -n "$client_uuid" ]; then
    "$KCADM" update "clients/$client_uuid" -r "$REALM" \
      -s 'redirectUris=["http://127.0.0.1:8088/dashboard/*", "http://127.0.0.1:8088/dashboard/", "http://127.0.0.1:8088/dashboard", "http://127.0.0.1:8088/*"]' \
      -s 'webOrigins=["http://127.0.0.1:8088", "+", "*"]' >/dev/null
  fi
}
ensure_dashboard_client

# Tự động tạo sẵn tài khoản analyst mặc định để đăng nhập vào Dashboard, Grafana, Kibana
ensure_user() {
  username="$1"
  password="$2"
  email="$3"
  role_name="$4"

  if ! "$KCADM" get users -r "$REALM" -q "username=$username" 2>/dev/null | grep -q "\"username\"[[:space:]]*:[[:space:]]*\"$username\""; then
    "$KCADM" create users -r "$REALM" \
      -s "username=$username" \
      -s "email=$email" \
      -s "emailVerified=true" \
      -s "enabled=true" >/dev/null
  fi

  "$KCADM" set-password -r "$REALM" --username "$username" --new-password "$password" >/dev/null 2>&1 || true
  "$KCADM" add-roles -r "$REALM" --uusername "$username" --rolename "$role_name" --rolename "report-export" --rolename "honeypot-admin" >/dev/null 2>&1 || true
}

ensure_user "analyst" "12345678" "analyst@honeypot.local" "honeypot-analyst"

echo "Keycloak observability roles, clients, and default analyst account are synchronized."
