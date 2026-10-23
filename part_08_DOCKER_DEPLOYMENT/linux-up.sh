#!/usr/bin/env sh
set -eu

project_dir=$(CDPATH= cd -- "$(dirname -- "$0")" && pwd)
secret_dir="$project_dir/secrets"
mkdir -p "$secret_dir"

make_secret() {
  path="$secret_dir/$1.txt"
  if [ ! -f "$path" ]; then
    umask 077
    openssl rand -hex 32 > "$path"
    printf 'Created local secret: %s\n' "$1"
  fi
}

for name in postgres_password part3_ingest_api_key part3_analyst_api_key part2_admin_password redis_password keycloak_admin_password keycloak_db_password grafana_admin_password; do
  make_secret "$name"
done

cd "$project_dir"
docker compose config --quiet
docker compose up -d --build
docker compose ps

printf '\nCore stack: http://127.0.0.1:8088\n'
printf 'SSH honeypot: ssh -p 2222 admin@127.0.0.1\n'
printf 'Keycloak:   http://127.0.0.1:8180/admin/\n'
printf 'Read HUONG_DAN_SU_DUNG.md before creating the analyst account.\n'
