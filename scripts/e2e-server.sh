#!/usr/bin/env bash
# Copyright (c) 2022 Nitro Agility S.r.l.
# SPDX-License-Identifier: Apache-2.0
#
# Starts the Permguard PERMGUARD_CONTRACT pins as two all-in-one processes on loopback, one whose
# Planes listen over TLS (config.local-tls.yml) and one over mutual TLS (config.local-mtls.yml), and
# in each: gives the development administrator `zone-manager` on its Control Plane, makes the workload
# `sdk` of the tenant `application`, proved by a certificate of the development CA (the Identity Source
# `local`), with `evaluator` on every Data Plane, and publishes a ledger `e2e/policies` that permits
# `User:alice` to `read` and nothing else. Waits
# until each Data Plane serves it, writes what the end-to-end test needs to `e2e.json`, and prints the
# directory it works in; `scripts/e2e-server.sh stop <directory>` stops both servers.
#
# The binaries are those of the release the pin names when it is a tag, or, for a commit, the
# directory PERMGUARD_BIN names, where `permguard-all-in-one` and `permguard` were built from it.
# PERMGUARD_SOURCE, a checkout of Permguard, is read instead of GitHub for the configurations.
# E2E_PORT_OFFSET moves every port when another server holds them; the mTLS server's are 200 above.
#
# The three steps run apart too, for a caller that runs the servers itself: `configure <directory>`
# writes `<directory>/tls/config.yml` and `<directory>/mtls/config.yml`, each server is started from its
# own directory with `permguard-all-in-one config.yml`, and `prepare <directory>` does the rest.
set -euo pipefail

if [[ "${1:-}" == "stop" ]]; then
  for pid in "$2"/*/server.pid; do
    kill "$(cat "$pid")" 2>/dev/null || true
  done
  exit 0
fi

step=all
if [[ "${1:-}" == "configure" || "${1:-}" == "prepare" ]]; then
  step="$1"
  shift
fi
root="$(cd "$(dirname "$0")/.." && pwd)"
pin="$(tr -d '[:space:]' < "$root/PERMGUARD_CONTRACT")"
work="${1:-$(mktemp -d)}"
mkdir -p "$work/bin"

if [[ -n "${PERMGUARD_BIN:-}" ]]; then
  bin="$PERMGUARD_BIN"
elif [[ "$pin" == v* ]]; then
  case "$(uname -s)-$(uname -m)" in
    Linux-x86_64) platform="Linux_x86_64" ;;
    Linux-aarch64) platform="Linux_arm64" ;;
    Darwin-arm64) platform="Darwin_arm64" ;;
    Darwin-x86_64) platform="Darwin_x86_64" ;;
    *) echo "no Permguard release for $(uname -s)-$(uname -m)" >&2; exit 1 ;;
  esac
  for package in all_in_one cli; do
    curl -fsSL "https://github.com/permguard/permguard/releases/download/${pin}/permguard_${package}_${platform}.tar.gz" \
      | tar -xz -C "$work/bin"
  done
  bin="$work/bin"
else
  echo "PERMGUARD_CONTRACT pins the commit ${pin}, which has no release: build permguard-all-in-one and permguard from it and name their directory in PERMGUARD_BIN" >&2
  exit 1
fi

source_of() {
  if [[ -n "${PERMGUARD_SOURCE:-}" ]]; then
    git -C "$PERMGUARD_SOURCE" show "${pin}:$1"
  else
    curl -fsSL "https://raw.githubusercontent.com/permguard/permguard/${pin}/$1"
  fi
}

offset="${E2E_PORT_OFFSET:-0}"
domain="permguard://cluster.local/global/default"
cat > "$work/policies.cedar" <<'CEDAR'
@alias("alice-reads")
permit (
    principal == User::"alice",
    action == Action::"read",
    resource
);
CEDAR

# Writes the configuration of `config` in `$work/$name`, its ports moved by `shift`.
configure() {
  local name="$1" config="$2" shift="$3"
  local dir="$work/$name"
  mkdir -p "$dir/ws" "$dir/home"
  source_of "crates/permguard-all-in-one/${config}" > "$dir/config.yml"
  for port in 5443 5444 5445 6443 7443 8443 9443 10443 11443; do
    perl -pi -e "s/:${port}\b/:$((port + shift))/g" "$dir/config.yml"
  done
}

# Starts the server of `$work/$name`.
start() {
  local dir="$work/$1"
  # The script's own PERMGUARD_* variables are no settings: the server refuses a name it does not know.
  (cd "$dir" && exec env -u PERMGUARD_BIN -u PERMGUARD_SOURCE "$bin/permguard-all-in-one" "$dir/config.yml" \
    > "$dir/server.log" 2>&1) &
  echo $! > "$dir/server.pid"
}

# Waits for the server of `$work/$name`, its ports moved by `shift`, and prepares it.
prepare() {
  local name="$1" shift="$2"
  local dir="$work/$name"
  local volume tls platform control data
  volume="$(sed -n 's/^working_dir: *//p' "$dir/config.yml")"
  tls="$dir/$volume/tls"
  platform="https://localhost:$((11443 + shift))"
  # By the DNS name the Planes' credentials hold beside their identifier, which the CLI and a
  # client check.
  control="https://localhost:$((6443 + shift))"
  data="https://localhost:$((7443 + shift))"
  for _ in $(seq 1 120); do
    if [[ -f "$dir/server.pid" ]] && ! kill -0 "$(cat "$dir/server.pid")" 2>/dev/null; then
      echo "the ${name} server stopped; its log:" >&2
      tail -20 "$dir/server.log" >&2
      exit 1
    fi
    # The Platform Plane answers before the Control and Data Planes listen: wait for all three.
    if [[ -f "$tls/ca.pem" ]] && curl -fsS --cacert "$tls/ca.pem" "$platform/.well-known/permguard-platform" > /dev/null 2>&1 &&
      curl -sS --cacert "$tls/ca.pem" -o /dev/null "$control/" 2>/dev/null &&
      curl -sS --cacert "$tls/ca.pem" -o /dev/null "$data/" 2>/dev/null; then
      break
    fi
    sleep 1
  done

  # The CLI of this server, as `person` (`administrator` or `developer`), its token cache its own.
  pg() {
    local person="$1"
    shift
    HOME="$dir/home" \
      PERMGUARD_PLATFORM="$domain/platform-plane" PERMGUARD_PLATFORM_ENDPOINT="$platform" \
      PERMGUARD_PLATFORM_ANCHOR="$tls/ca.pem" PERMGUARD_TLS_CA_FILE="$tls/ca.pem" \
      PERMGUARD_CREDENTIAL_CERT="$tls/$person.pem" PERMGUARD_CREDENTIAL_KEY="$tls/$person.key" \
      "$bin/permguard" "$@"
  }
  local administrator="$domain/authority-plane/tenants/administration/identity/administrator"
  pg administrator authority identities permissions attach administrator --tenant administration \
    --resource "$domain/control-plane/local" --permission 'zone-manager@plane/control/*' > /dev/null
  # The change revoked the administrator's tokens: none is kept.
  rm -rf "$dir/home/.permguard/cli/tokens"
  # The workload's certificate, signed by the development CA the Identity Source `local` holds: its one SAN URI
  # the workload's Permguard ID, its key P-256 PKCS#8 and its owner's alone.
  local workload="$domain/authority-plane/tenants/application/workload/sdk"
  (umask 077 && openssl genpkey -algorithm EC -pkeyopt ec_paramgen_curve:P-256 -out "$dir/sdk.key" 2> /dev/null)
  openssl req -new -key "$dir/sdk.key" -subj "/CN=sdk" -out "$dir/sdk.csr" 2> /dev/null
  printf 'subjectAltName=URI:%s\nbasicConstraints=critical,CA:FALSE\nkeyUsage=critical,digitalSignature\nextendedKeyUsage=clientAuth\n' \
    "$workload" > "$dir/sdk.ext"
  openssl x509 -req -in "$dir/sdk.csr" -CA "$tls/ca.pem" -CAkey "$tls/ca.key" -CAcreateserial -days 1 \
    -extfile "$dir/sdk.ext" -out "$dir/sdk.pem" 2> /dev/null
  pg administrator authority identities create sdk --tenant application --source local --subject "$workload" > /dev/null
  pg administrator authority identities permissions attach sdk --tenant application \
    --resource "$domain/data-plane/" --permission 'evaluator@plane/data/tenant/application/profile/native/*' > /dev/null
  PERMGUARD_CONTROL_PLANE="$domain/control-plane/local" PERMGUARD_CONTROL_PLANE_ENDPOINT="$control" \
    pg administrator zones create e2e > /dev/null
  PERMGUARD_CONTROL_PLANE="$domain/control-plane/local" PERMGUARD_CONTROL_PLANE_ENDPOINT="$control" \
    pg developer ledgers create policies --zone e2e > /dev/null
  pg developer -w "$dir/ws" init policies --language cedar > /dev/null
  cp "$work/policies.cedar" "$dir/ws/cedar/policies.cedar"
  pg developer -w "$dir/ws" remote add origin "$domain/control-plane/local" --url "$control" > /dev/null
  local ledger="origin/tenants/application/profile/native/zones/e2e/ledgers/policies" identity
  identity="$(pg developer -w "$dir/ws" checkout "$ledger" 2>&1 | grep -o 'sha256:[0-9a-f]*' | head -1 || true)"
  pg developer -w "$dir/ws" checkout "$ledger" --accept-identity "$identity" > /dev/null
  pg developer -w "$dir/ws" apply -m "e2e policies" > /dev/null

  # Served once the Data Plane mirrored the ledger: alice's read is permitted. An mTLS listener admits no
  # caller without a token: the developer's, bound to its certificate, shown on the same connection.
  local request='{"zone":"e2e","ledger":"policies","subject":{"type":"User","id":"alice"},"action":{"name":"read"},"resource":{"type":"Document","id":"d"}}'
  local authorization=()
  if [[ "$name" == mtls ]]; then
    pg developer authority token --resource "$domain/data-plane/local" --out "$dir/developer.token" > /dev/null
    authorization=(-H "authorization: Bearer $(cat "$dir/developer.token")")
  fi
  for _ in $(seq 1 120); do
    if curl -fsS --cacert "$tls/ca.pem" --cert "$tls/developer.pem" --key "$tls/developer.key" -X POST \
      "$data/access/v1/evaluation" -H 'content-type: application/json' ${authorization[@]+"${authorization[@]}"} \
      -d "$request" 2>/dev/null | grep -q '"decision":true'; then
      printf '"%s": {"platform": "%s", "data": "%s", "ca": "%s", "certificate": "%s", "key": "%s", "workload_certificate": "%s", "workload_key": "%s"}' \
        "$name" "$platform" "localhost:$((7443 + shift))" "$tls/ca.pem" "$tls/developer.pem" "$tls/developer.key" \
        "$dir/sdk.pem" "$dir/sdk.key"
      return 0
    fi
    sleep 1
  done
  echo "the ${name} Data Plane never served the e2e ledger; its log:" >&2
  tail -50 "$dir/server.log" >&2
  exit 1
}

if [[ "$step" != prepare ]]; then
  configure tls config.local-tls.yml "$offset"
  configure mtls config.local-mtls.yml "$((offset + 200))"
fi
if [[ "$step" == configure ]]; then
  exit 0
fi
if [[ "$step" == all ]]; then
  start tls
  start mtls
fi
tls_entry="$(prepare tls "$offset")"
mtls_entry="$(prepare mtls "$((offset + 200))")"
printf '{"resource": "%s", %s, %s}\n' "$domain/data-plane/local" "$tls_entry" "$mtls_entry" > "$work/e2e.json"
echo "$work"
