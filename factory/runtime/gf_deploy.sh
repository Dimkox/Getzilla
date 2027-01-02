#!/usr/bin/env bash
# Getzilla Factory release toolkit: the persistent database, the release, the worker clone, the
# environment, the actors, the units. Runs as root: gf_deploy.sh <stage> [argument]. Stages are
# safe to repeat. Prints no secret.
#
#   pg                 persistent PostgreSQL container getzilla-factory-postgres on the volume getzilla-factory-pgdata,
#                      published on 127.0.0.1:55432 only
#   release SHA        /opt/getzilla-factory/releases/SHA (clone of the exact commit, virtual environment), current -> SHA
#   clone SHA          /var/lib/getzilla-factory/repo: the own clone of the worker, detached at SHA
#   env                /etc/getzilla-factory: passwords, environment files, actor tokens
#   bootstrap DB       migrations and the logins of database DB (factory_lab or factory_t03)
#   intake SHA | intake-off SHA   install disabled intake units or remove them after stopping
#   intake-linux-ledger SHA        provision the separate Linux-only intake ledger once, before installing intake
#   retry-packet SHA   back up the intake ledger and release the failed #857 pin
#   retry-issue SHA    back up the Linux-only ledger and release the selected issue whose
#                      newest task stopped in needs_human, for a new admission on this release
#   units SHA          system units of the server and the worker from the templates of release SHA
#   packet-worker SHA [main | l5/linux-only-20261225 ISSUE]
#   packet-worker-off SHA [main | l5/linux-only-20261225 ISSUE]
#                      select the packet writer or restore prior settings and the main publisher selector
#   start|stop|status|restart
#                      the server and the worker: a restart covers both, so the worker never stays
#                      on the previous code; after start and restart each unit must be active and
#                      running, or the stage fails with the name, the state and the exit status of
#                      the unit and the latest messages of the service manager about it (the lines
#                      of the service itself stay in the journal); GF_RUN_DIR names the runtime
#                      directory that is listed for diagnosis only; the units of the T03 graph
#                      (getzilla-factory-t03*) are never touched here - the operator stops and starts them
#
# The host identity is parameterized through the environment: GF_SOURCE (the local checkout that
# release and clone fetch from), GF_CONSTRAINTS (the pip constraints of the release venv),
# GF_TOOL_DIR (the directory that holds gf_bootstrap.py; the directory of this script by default)
# and GF_DOCKER_LOCK (the lock file of the docker calls).
set -euo pipefail
umask 077
release_root=/opt/getzilla-factory
state=/var/lib/getzilla-factory
etc=/etc/getzilla-factory
service_user=getzilla-factory
pg_name=getzilla-factory-postgres
pg_volume=getzilla-factory-pgdata
pg_port=55432
pg_env=/etc/getzilla-factory-pg.env
pg_image=postgres:17.6-bookworm
constraints=${GF_CONSTRAINTS:-}
source=${GF_SOURCE:-}
tool_dir=${GF_TOOL_DIR:-$(cd "$(dirname "$(readlink -f "$0")")" && pwd)}
lock=${GF_DOCKER_LOCK:-$state/docker-deploy.lock}
repository=Dimkox/Getzilla
# The directory that the server creates at start: a diagnostic of the stage only.
run_dir=${GF_RUN_DIR:-/run/getzilla-factory}
workflow_root=$state/workflow/lab
# The test graph has the repository identity of the tests.
[ "${2:-}" = factory_lab ] && repository=owner/repository

docker_locked() { flock -w 900 "$lock" docker "$@"; }

# After start or restart every unit of the release must be active and running. A start that the
# service manager accepted is not a service that runs: a unit that is not running is named with
# its state, and the stage fails (#812). The tail holds only the messages of the service manager
# about the unit (the exit status, the restart count): they carry no value of the service. The
# lines of the service itself stay in the journal, where the operator reads them on the host.
check_units_active() {
  local unit state facts failed=0
  for unit in getzilla-factory.service getzilla-factory-worker.service; do
    state=$({ systemctl show "$unit" --property=ActiveState,SubState --value 2>/dev/null || true; } | paste -sd' ' -)
    if [ "$state" != "active running" ]; then
      facts=$({ systemctl show "$unit" --property=Result,ExecMainStatus,NRestarts --value 2>/dev/null || true; } \
        | paste -sd' ' -)
      echo "unit $unit is not active and running: ${state:-unknown}; result, exit status, restarts: ${facts:-unknown}" >&2
      { journalctl --unit "$unit" _PID=1 --lines 8 --no-pager --output cat 2>/dev/null || true; } | cut -c1-200 >&2
      echo "the lines of the service itself are in the journal of the host: journalctl --unit $unit --lines 20" >&2
      failed=1
    fi
  done
  return "$failed"
}
hex32() { openssl rand -hex 32; }
# A file that the service user reads: mode 0600, owner getzilla-factory, written by a rename.
service_file() { local path=$1; printf '%s\n' "$2" > "$path.new"; chmod 0600 "$path.new"; chown "$service_user:$service_user" "$path.new"; mv -f "$path.new" "$path"; }

# The model writer refuses to start without isolation. Own just this drop-in.
install_worker_boundary() (
  local dir="/etc/systemd/system/getzilla-factory-worker.service.d"
  local target=$dir/99-model-boundary.conf
  if [[ ! -e $dir && ! -L $dir ]]; then
    mkdir -m 0755 "$dir"
  fi
  local mode
  mode=$(stat -c %a "$dir")
  if [[ -L $dir || ! -d $dir || ! -O $dir ]] || (( (8#$mode & 022) != 0 )); then
    echo "unsafe worker drop-in directory" >&2
    exit 1
  fi
  exec 9< "$dir"
  flock -w 30 9
  local tmp
  tmp=$(mktemp "$dir/.boundary.XXXXXXXX")
  trap 'rm -f -- "$tmp"' EXIT
  printf '%s\n' '[Service]' 'Environment=FACTORY_WORKER_ISOLATION=bubblewrap' > "$tmp"
  chmod 0644 "$tmp"
  if [[ -e $target || -L $target ]]; then
    if [[ -L $target || ! -f $target || ! -O $target || $(stat -c %h "$target") != 1 ]]; then
      echo "unsafe worker boundary file" >&2
      exit 1
    fi
    if [[ -s $target ]]; then
      cmp -s "$tmp" "$target" || { echo "conflicting worker boundary" >&2; exit 1; }
      if [[ $(stat -c %a "$target") == 644 ]]; then exit 0; fi
    fi
  fi
  mv -fT -- "$tmp" "$target"
)

case "${1:-}" in
  pg)
    if [ ! -f "$pg_env" ]; then printf 'POSTGRES_PASSWORD=%s\n' "$(hex32)" > "$pg_env"; chmod 0600 "$pg_env"; fi
    docker volume inspect "$pg_volume" >/dev/null 2>&1 || docker volume create "$pg_volume" >/dev/null
    if ! docker container inspect "$pg_name" >/dev/null 2>&1; then
      id=$(docker_locked run --detach --name "$pg_name" --restart unless-stopped --label getzilla.task=GZDEV-264 \
        --publish "127.0.0.1:$pg_port:5432" --env-file "$pg_env" --volume "$pg_volume:/var/lib/postgresql/data" "$pg_image")
      echo "container $id"
    fi
    docker_locked start "$pg_name" >/dev/null 2>&1 || true
    for tick in $(seq 1 40); do docker exec "$pg_name" pg_isready -h 127.0.0.1 -U postgres >/dev/null 2>&1 && break; sleep 1; done
    docker exec "$pg_name" psql -U postgres -Atc "select 'postgres ready, databases: '||string_agg(datname,',' order by datname) from pg_database" | grep -v -E "^template|^postgres$"
    echo "volume: $(docker volume inspect "$pg_volume" --format '{{.Mountpoint}}')"
    ;;

  release)
    sha=${2:?exact commit}
    [[ "$sha" =~ ^[0-9a-f]{40}$ ]]
    [ -n "$source" ] || { echo "set GF_SOURCE: the local checkout that the release clones from" >&2; exit 2; }
    [ -n "$constraints" ] || { echo "set GF_CONSTRAINTS: the pip constraints of the release venv" >&2; exit 2; }
    [ -f "$tool_dir/gf_bootstrap.py" ] || { echo "gf_bootstrap.py is missing beside the script (GF_TOOL_DIR)" >&2; exit 2; }
    target=$release_root/releases/$sha
    # Host-local deployment tools, readable by the service user.
    install -d -m 0755 "$release_root/tool"
    install -m 0644 "$tool_dir/gf_bootstrap.py" "$release_root/tool/gf_bootstrap.py"
    if [ ! -d "$target/repository/.git" ]; then
      install -d -m 0755 "$release_root" "$release_root/releases"
      [ -e "$target" ] || mkdir -m 0755 "$target"
      git -c safe.directory="$source" -c protocol.file.allow=always clone -q --no-local --no-hardlinks --no-checkout \
        -- "$source" "$target/repository"
      # A remote-tracking merge may require an explicit fetch by SHA.
      git -C "$target/repository" -c "safe.directory=$source" fetch -q "$source" "$sha"
      git -C "$target/repository" checkout -q --detach "$sha"
      git -C "$target/repository" remote set-url origin https://github.com/Dimkox/getzilla.git
    fi
    [[ $(git -C "$target/repository" rev-parse --verify HEAD) == "$sha" ]]
    git -C "$target/repository" diff --quiet "$sha" -- factory delivery scripts/getzilla_native_release_host.py
    packages=("$target/repository/factory")
    if [ -f "$target/repository/scripts/getzilla_native_release_host.py" ]; then
      packages+=("$target/repository/delivery")
    fi
    if [ -f "$target/RELEASE_SHA" ]; then
      [[ $(cat "$target/RELEASE_SHA") == "$sha" ]]
    else
      python3 -m venv "$target/venv"
      "$target/venv/bin/python" -m pip install -q --disable-pip-version-check -c "$constraints" "${packages[@]}"
    fi
    # The native host defers these imports until activation. Check even a reused venv.
    [ -x "$target/venv/bin/getzilla-factory" ]
    "$target/venv/bin/python" -m pip check -q
    if [ "${#packages[@]}" -gt 1 ]; then
      "$target/venv/bin/python" -IB -c 'from getzilla_delivery.application_target import ApplicationRelease, ApplicationTarget
from getzilla_delivery.application_recovery import SQLiteApplicationGuard'
    fi
    [ -f "$target/RELEASE_SHA" ] || printf '%s\n' "$sha" > "$target/RELEASE_SHA"
    chmod -R a+rX "$target"
    ln -sfn "$target" "$release_root/current"
    echo "release $sha: $("$target/venv/bin/python" -m pip list --disable-pip-version-check 2>/dev/null | grep -i -E '^(getzilla-factory|fastapi|psycopg|httpx|uvicorn) ' | tr '\n' ';')"
    echo "current -> $(readlink "$release_root/current")"
    ;;

  clone)
    sha=${2:?exact commit}
    [[ "$sha" =~ ^[0-9a-f]{40}$ ]]
    [ -n "$source" ] || { echo "set GF_SOURCE: the local checkout that the clone fetches from" >&2; exit 2; }
    if [ ! -d "$state/repo/.git" ]; then
      git -c safe.directory="$source" -c protocol.file.allow=always clone -q --no-local --no-hardlinks --no-checkout \
        -- "$source" "$state/repo.new"
      git -C "$state/repo.new" remote set-url origin https://github.com/Dimkox/getzilla.git
      mv "$state/repo.new" "$state/repo"
    fi
    git -C "$state/repo" -c safe.directory="$state/repo" -c "safe.directory=$source" fetch -q "$source" "$sha"
    git -C "$state/repo" -c safe.directory="$state/repo" checkout -q --detach "$sha"
    chown -R "$service_user:$service_user" "$state"
    echo "worker clone: $(git -C "$state/repo" -c safe.directory="$state/repo" rev-parse HEAD) at $state/repo"
    ;;

  env)
    install -d -m 0700 -o "$service_user" -g "$service_user" "$etc" "$etc/tokens"
    # The database passwords are written once and are then kept.
    for name in runtime attestor coordinator validator adjudicator; do
      if [ ! -s "$etc/$name.password" ]; then service_file "$etc/$name.password" "$(hex32)"; fi
    done
    runtime_password=$(cat "$etc/runtime.password"); attestor_password=$(cat "$etc/attestor.password")
    coordinator_password=$(cat "$etc/coordinator.password"); validator_password=$(cat "$etc/validator.password")
    adjudicator_password=$(cat "$etc/adjudicator.password")
    . "$pg_env"
    db=${2:-factory_lab}
    [ "$db" = factory_lab ] || [ "$db" = factory_t03 ]
    service_file "$etc/factory.env" "FACTORY_DATABASE_URL=postgresql://claw_factory_runtime:${runtime_password}@127.0.0.1:${pg_port}/${db}
FACTORY_ARTIFACT_ATTESTOR_DATABASE_URL=postgresql://claw_factory_attestor:${attestor_password}@127.0.0.1:${pg_port}/${db}
FACTORY_SOCKET_PATH=/run/getzilla-factory/control.sock
FACTORY_ACTORS_FILE=$etc/actors.json
FACTORY_EXECUTION_ENABLED=true
# The three logins of the semantic acceptance: one role never records and decides.
FACTORY_SEMANTIC_COORDINATOR_DATABASE_URL=postgresql://claw_semantic_coordinator:${coordinator_password}@127.0.0.1:${pg_port}/${db}
FACTORY_SEMANTIC_VALIDATOR_DATABASE_URL=postgresql://claw_semantic_validator:${validator_password}@127.0.0.1:${pg_port}/${db}
FACTORY_SEMANTIC_ADJUDICATOR_DATABASE_URL=postgresql://claw_semantic_adjudicator:${adjudicator_password}@127.0.0.1:${pg_port}/${db}
FACTORY_WORKER_PROFILE_FILE=$etc/worker-profile.json
FACTORY_WORKER_ID=claw-worker
FACTORY_WORKER_REPOSITORY=$repository
FACTORY_WORKER_RECOVERY_ACTOR=claw-recovery
FACTORY_WORKER_LEASE_SECONDS=300
FACTORY_WORKER_MAX_STEPS=32"
    service_file "$etc/worker.env" "FACTORY_WORKER_TOKEN_FILE=$etc/tokens/worker.token
FACTORY_WORKER_WORKFLOW_ROOT=$workflow_root"
    unset POSTGRES_PASSWORD runtime_password attestor_password coordinator_password validator_password adjudicator_password
    for token in operator worker recovery coordinator validator adjudicator cancel-operator; do
      if [ ! -s "$etc/tokens/$token.token" ]; then service_file "$etc/tokens/$token.token" "$(hex32)"; fi
    done
    python3 - "$etc" <<'PYEOF'
import json, os, sys
from pathlib import Path
etc = Path(sys.argv[1])
def actor(actor_id, kind, scopes, repositories):
    return {"actor_id": actor_id, "kind": kind, "scopes": scopes, "repositories": repositories,
            "token_file": str(etc / "tokens" / {"claw-operator": "operator", "claw-worker": "worker", "claw-recovery": "recovery",
                                                "claw-coordinator": "coordinator", "claw-validator": "validator",
                                                "claw-adjudicator": "adjudicator", "claw-cancel-operator": "cancel-operator"}[actor_id]) + ".token"}
execution = ["task:claim", "task:execute", "task:heartbeat", "task:release"]
document = {"actors": [
    actor("claw-operator", "operator", ["task:submit"], ["Dimkox/Getzilla"]),
    actor("claw-cancel-operator", "operator", ["task:cancel"], ["Dimkox/Getzilla"]),
    actor("claw-worker", "worker", execution + ["task:budget"], ["Dimkox/Getzilla", "owner/repository"]),
    actor("claw-coordinator", "operator", ["task:read", "semantic:read", "semantic:publish", "semantic:assign"], ["Dimkox/Getzilla", "owner/repository"]),
    actor("claw-validator", "validator", ["task:read", "semantic:read", "semantic:validate"], ["Dimkox/Getzilla", "owner/repository"]),
    actor("claw-adjudicator", "adjudicator", ["task:read", "semantic:read", "semantic:adjudicate"], ["Dimkox/Getzilla", "owner/repository"]),
    actor("claw-recovery", "operator", ["task:read", "task:submit", "factory:reconcile"] + execution + ["task:budget"], ["*"]),
]}
path = etc / "actors.json"
path.write_text(json.dumps(document) + "\n", encoding="utf-8")
os.chmod(path, 0o600)
os.chown(path, *[int(value) for value in __import__("pwd").getpwnam("getzilla-factory")[2:4]])
print("actors:", ", ".join(a["actor_id"] for a in document["actors"]))
PYEOF
    echo "environment files in $etc for database $db"
    ls -l "$etc" | awk '{print $1, $3, $9}' | tail -n +2
    ;;

  bootstrap)
    db=${2:?database name}
    [ "$db" = factory_lab ] || [ "$db" = factory_t03 ]
    docker exec "$pg_name" psql -U postgres -Atc "SELECT 1 FROM pg_database WHERE datname='$db'" | grep -q 1 \
      || docker exec "$pg_name" psql -U postgres -Atc "CREATE DATABASE $db"
    # The migrator and the logins connect to the database that the server uses. The passwords stay in
    # the environment file of the service user; they are never arguments of a process.
    service_file "$etc/bootstrap.env" "FACTORY_MIGRATOR_DATABASE_URL=postgresql://postgres:$(sed -n 's/^POSTGRES_PASSWORD=//p' "$pg_env")@127.0.0.1:${pg_port}/${db}
FACTORY_DATABASE_URL=$(sed -n 's/^FACTORY_DATABASE_URL=//p' "$etc/factory.env")
FACTORY_ARTIFACT_ATTESTOR_DATABASE_URL=$(sed -n 's/^FACTORY_ARTIFACT_ATTESTOR_DATABASE_URL=//p' "$etc/factory.env")
FACTORY_RUNTIME_LOGIN=claw_factory_runtime
FACTORY_RUNTIME_PASSWORD=$(cat "$etc/runtime.password")
FACTORY_ARTIFACT_ATTESTOR_LOGIN=claw_factory_attestor
FACTORY_ARTIFACT_ATTESTOR_PASSWORD=$(cat "$etc/attestor.password")
FACTORY_SEMANTIC_COORDINATOR_PASSWORD=$(cat "$etc/coordinator.password")
FACTORY_SEMANTIC_VALIDATOR_PASSWORD=$(cat "$etc/validator.password")
FACTORY_SEMANTIC_ADJUDICATOR_PASSWORD=$(cat "$etc/adjudicator.password")"
    nsenter -t 1 -n runuser -u "$service_user" -- env PYTHONDONTWRITEBYTECODE=1 \
      "$release_root/current/venv/bin/python" "$release_root/tool/gf_bootstrap.py" "$etc/bootstrap.env" 2>&1 \
      | sed -E 's#postgresql://[^ "]+#<database url>#g' | tail -6
    ;;

  resetlab)
    # The test graph starts on an empty database: the intakes of an earlier build are not tasks of this graph.
    db=factory_lab
    systemctl stop getzilla-factory-worker.service 2>/dev/null || true
    systemctl stop getzilla-factory.service || true
    docker exec "$pg_name" psql -U postgres -Atc "SELECT pg_terminate_backend(pid) FROM pg_stat_activity WHERE datname='$db' AND pid<>pg_backend_pid()" >/dev/null
    docker exec "$pg_name" psql -U postgres -Atc "DROP DATABASE IF EXISTS $db"
    exec "$0" bootstrap "$db"
    ;;

  packet-worker|packet-worker-off)
    sha=${2:?exact commit}
    packet_ref=${3-main}
    issue=${4-}
    valid_issue() {
      local LC_ALL=C
      [[ $1 =~ ^[1-9][0-9]{0,18}$ && ( ${#1} -lt 19 || $1 < 9223372036854775808 ) ]]
    }
    if [[ $packet_ref == l5/linux-only-20261225 ]]; then
      [[ $# == 4 ]] && valid_issue "$issue" || exit 2
    else
      [[ $packet_ref == main && $# -le 3 ]]
    fi
    [[ "$sha" =~ ^[0-9a-f]{40}$ ]]
    target=$release_root/releases/$sha
    [[ $(readlink "$release_root/current") == "$target" && $(cat "$target/RELEASE_SHA") == "$sha" ]]
    system=/etc/systemd/system
    worker=$system/getzilla-factory-worker.service.d
    server=$system/getzilla-factory.service.d
    tools=/usr/local/libexec
    directories=("$system" "$worker" "$server")
    if [[ $1 == packet-worker ]]; then directories+=("${tools%/*}" "$tools"); fi
    for dir in "${directories[@]}"; do
      if [[ ( $dir == "$server" || $dir == "$tools" ) && ! -e $dir && ! -L $dir ]]; then
        mkdir -m 0755 "$dir"
      fi
      [[ -d $dir && ! -L $dir && -O $dir ]]
      mode=$(stat -c %a "$dir")
      (( (8#$mode & 022) == 0 ))
    done
    exec 9< "$system"
    flock -w 30 9
    tmp=$(mktemp -d "$system/.packet.XXXXXXXX")
    modified=()
    finish_packet() {
      local rc=$? i
      if ((rc != 0 && ${#modified[@]})); then
        for i in "${modified[@]}"; do
          if [[ -e $tmp/previous-$i ]]; then
            mv -T "$tmp/previous-$i" "${files[i]}"
          else
            rm -f -- "${files[i]}"
          fi
        done
        systemctl daemon-reload || echo "reload after packet rollback failed" >&2
      fi
      rm -f -- "$tmp"/{profile,off,worker,server,previous-0,previous-1,previous-2,prior}
      rmdir "$tmp"
    }
    trap 'finish_packet "$1"' EXIT
    printf '%s\n' 'FACTORY_WORKER_PROFILE_FILE=/etc/getzilla-factory/worker-profile-packet-v2.json' \
      'FACTORY_WORKER_REPOSITORY=Dimkox/Getzilla' "FACTORY_PACKET_BASE=$sha" > "$tmp/profile"
    printf '%s\n' "FACTORY_PACKET_BASE_REF=$packet_ref" >> "$tmp/profile"
    if [[ $packet_ref != main ]]; then
      printf '%s\n' "FACTORY_LINUX_ONLY_ISSUE=$issue" >> "$tmp/profile"
    fi
    # Retain an explicit main-only selector after packet-worker-off. Publisher
    # services must never silently resume main after a lost Linux selector.
    printf '%s\n' 'FACTORY_PACKET_BASE_REF=main' > "$tmp/off"
    printf '%s\n' '[Service]' "EnvironmentFile=$system/getzilla-packet.conf" > "$tmp/server"
    # Reset just the ordinary worker list. Keep the existing DAG file untouched for rollback.
    printf '%s\n' '[Service]' 'EnvironmentFile=' 'EnvironmentFile=/etc/getzilla-factory/factory.env' \
      'EnvironmentFile=/etc/getzilla-factory/worker.env' "EnvironmentFile=$system/getzilla-packet.conf" > "$tmp/worker"
    chmod 0644 "$tmp"/{profile,off,worker,server}
    files=("$system/getzilla-packet.conf" "$server/99-packet-worker.conf" "$worker/99-packet-worker.conf")
    parts=(profile server worker)
    prior_ref=main
    prior_issue=
    prior_mode=off
    for i in 0 1 2; do
      file=${files[i]}
      if [[ -e $file || -L $file ]]; then
        [[ -f $file && ! -L $file && -O $file && $(stat -c %a "$file") == 644 && $(stat -c %h "$file") == 1 ]]
        if [[ $i != 0 ]]; then
          cmp -s "$file" "$tmp/${parts[i]}" || { echo "conflicting packet unit" >&2; exit 1; }
          continue
        fi
        if cmp -s "$file" "$tmp/off"; then continue; fi
        prior_mode=packet
        # Only the original one-line selector and exact earlier packet selectors can migrate.
        [[ $(stat -c %s "$file") -le 320 ]] || { echo "conflicting packet unit" >&2; exit 1; }
        prior_version=v2
        if grep -q '^FACTORY_WORKER_PROFILE_FILE=/etc/getzilla-factory/worker-profile-packet-v1\.json$' "$file"; then
          prior_version=v1
        fi
        printf '%s\n' "FACTORY_WORKER_PROFILE_FILE=/etc/getzilla-factory/worker-profile-packet-$prior_version.json" > "$tmp/prior"
        if ! cmp -s "$file" "$tmp/prior"; then
          old=$(sed -n '3s/^FACTORY_PACKET_BASE=//p' "$file")
          [[ "$old" =~ ^[0-9a-f]{40}$ ]] || { echo "conflicting packet unit" >&2; exit 1; }
          printf '%s\n' 'FACTORY_WORKER_REPOSITORY=Dimkox/Getzilla' "FACTORY_PACKET_BASE=$old" >> "$tmp/prior"
          old_ref=$(sed -n '4p' "$file")
          if [[ -n $old_ref ]]; then
            [[ $prior_version == v2 ]] || { echo "conflicting packet unit" >&2; exit 1; }
            case "$old_ref" in
              FACTORY_PACKET_BASE_REF=main) ;;
              FACTORY_PACKET_BASE_REF=l5/linux-only-20261225)
                prior_ref=l5/linux-only-20261225
                prior_issue=$(sed -n '5s/^FACTORY_LINUX_ONLY_ISSUE=//p' "$file")
                valid_issue "$prior_issue" || { echo "invalid prior packet issue" >&2; exit 1; }
                ;;
              *) echo "conflicting packet unit" >&2; exit 1;;
            esac
            printf '%s\n' "$old_ref" >> "$tmp/prior"
            if [[ $prior_ref != main ]]; then
              printf '%s\n' "FACTORY_LINUX_ONLY_ISSUE=$prior_issue" >> "$tmp/prior"
            fi
          fi
          cmp -s "$file" "$tmp/prior" || { echo "conflicting packet unit" >&2; exit 1; }
        fi
      fi
    done
    if [[ $prior_mode == off && ( -e ${files[1]} || -e ${files[2]} ) ]]; then
      echo "packet selector missing or inconsistent" >&2; exit 1
    fi
    if [[ $prior_ref != main ]]; then
      [[ $# -ge 3 && -f ${files[1]} && -f ${files[2]} ]] || { echo "explicit active packet ref required" >&2; exit 1; }
    fi
    next_ref=$packet_ref
    next_issue=$issue
    if [[ $1 == packet-worker-off ]]; then
      [[ $packet_ref == "$prior_ref" && $issue == "$prior_issue" ]] || { echo "explicit active packet mission required" >&2; exit 1; }
      next_ref=main
      next_issue=
    fi
    require_quiet_cutover() {
      local name facts loaded active file_state suffix link
      # This verifies current manager state only. The operator must independently
      # reconcile all tasks and remote publication effects and hold the window.
      # See factory/README.md (Linux-only profile cutover and rollback).
      quiet_unit() {
        local unit=$1; shift
        facts=$(systemctl "$@" show "$unit" -p ActiveState -p LoadState -p UnitFileState) || return 1
        active=$(sed -n 's/^ActiveState=//p' <<< "$facts")
        loaded=$(sed -n 's/^LoadState=//p' <<< "$facts")
        file_state=$(sed -n 's/^UnitFileState=//p' <<< "$facts")
        [[ $active == inactive && ( $loaded == loaded || $loaded == not-found ) ]] || return 1
        if [[ $unit == *.timer && $loaded != not-found ]]; then
          [[ $file_state == disabled ]] || return 1
        fi
      }
      for name in getzilla-factory.service getzilla-factory-worker.service \
        getzilla-factory-intake-sync.service getzilla-factory-intake.service getzilla-factory-intake.timer \
        getzilla-factory-publish-select.service getzilla-factory-publish-export.service getzilla-factory-publish-export.timer; do
        quiet_unit "$name" || return 1
      done
      for name in gz-publish.service gz-publish.timer gz-automerge.service gz-automerge.timer; do
        quiet_unit "$name" --user --machine=pall@.host || return 1
      done
      for suffix in -sync.service .service .timer; do
        name=getzilla-factory-intake$suffix
        [[ ! -e $system/$name && ! -L $system/$name && ! -e $system/$name.d && ! -L $system/$name.d ]] || return 1
        for link in "$system"/*.wants/"$name" "$system"/*.requires/"$name"; do
          [[ ! -e $link && ! -L $link ]] || return 1
        done
      done
    }
    cutover=no
    if [[ $prior_ref != "$next_ref" || $prior_issue != "$next_issue" ]]; then
      cutover=yes
      require_quiet_cutover || { echo "packet cutover not quiescent" >&2; exit 1; }
    fi
    replace_packet_file() {
      local i=$1 part=$2
      if [[ -e ${files[i]} ]]; then
        if cmp -s "${files[i]}" "$tmp/$part"; then return; fi
        cp -p "${files[i]}" "$tmp/previous-$i"
      fi
      mv -T "$tmp/$part" "${files[i]}"
      modified+=("$i")
    }
    if [[ $1 == packet-worker-off ]]; then
      for i in 2 1; do
        if [[ -e ${files[i]} ]]; then
          mv -T "${files[i]}" "$tmp/previous-$i"
          modified+=("$i")
        fi
      done
      replace_packet_file 0 off
    else
      client=$target/repository/factory/src/getzilla_factory/packet_client.py
      [[ -f $client && ! -L $client && -O $client ]]
      digest=$(sha256sum "$client" | cut -d' ' -f1)
      tool=$tools/getzilla-packet-$digest.py
      if [[ ! -e $tool && ! -L $tool ]]; then
        install -m 0644 "$client" "$tool"
      fi
      [[ -f $tool && ! -L $tool && -O $tool && $(stat -c %a "$tool") == 644 ]]
      cmp -s "$tool" "$client"
      runuser -u "$service_user" -- "$target/venv/bin/python" -IB -m getzilla_factory.packet_install
      if [[ $cutover == yes ]]; then
        require_quiet_cutover || { echo "packet cutover not quiescent" >&2; exit 1; }
      fi
      for i in 0 1 2; do
        replace_packet_file "$i" "${parts[i]}"
      done
    fi
    systemctl daemon-reload
    ;;

  intake|intake-off|intake-linux-ledger|retry-packet|retry-issue)
    sha=${2:?exact commit}
    [[ "$sha" =~ ^[0-9a-f]{40}$ ]]
    target=$release_root/releases/$sha
    [[ $(readlink -f "$release_root/current") == "$target" && $(cat "$target/RELEASE_SHA") == "$sha" ]]
    installer=$target/repository/factory/runtime/intake_units.py
    [[ -f $installer ]]
    created_sync=no
    action=remove
    if [[ $1 == retry-packet || $1 == retry-issue ]]; then
      action=$1
    elif [[ $1 == intake-linux-ledger ]]; then
      action=provision-linux-ledger
    elif [[ $1 == intake ]]; then
      action=install
      if ! getent passwd getzilla-intake-sync >/dev/null; then
        useradd --system --no-create-home --home-dir /nonexistent --shell /usr/sbin/nologin getzilla-intake-sync
        created_sync=yes
      fi
    fi
    if ! /usr/bin/python3 -ISB "$installer" "$action"; then
      if [[ $created_sync == yes ]]; then
        userdel getzilla-intake-sync || echo "sync account rollback failed" >&2
      fi
      exit 1
    fi
    ;;

  units)
    sha=${2:?exact commit}
    [[ "$sha" =~ ^[0-9a-f]{40}$ ]]
    templates=$release_root/releases/$sha/repository/factory/runtime
    [[ -f $templates/getzilla-factory.service.in && -f $templates/getzilla-factory-worker.service.in
       && -f $templates/getzilla-factory-model-proxy.service.in ]]
    install_worker_boundary
    install -m 0644 "$templates/getzilla-factory.service.in" /etc/systemd/system/getzilla-factory.service
    install -m 0644 "$templates/getzilla-factory-worker.service.in" /etc/systemd/system/getzilla-factory-worker.service
    # The model proxy carries code of the release too (the spool of the raw answers, GZDEV-426);
    # its template is installed only where the unit already exists: a stand without a model
    # writer gets no proxy from a release.
    if [[ -f /etc/systemd/system/getzilla-factory-model-proxy.service ]]; then
      install -m 0644 "$templates/getzilla-factory-model-proxy.service.in" /etc/systemd/system/getzilla-factory-model-proxy.service
    fi
    systemctl daemon-reload
    systemctl list-unit-files "getzilla-factory*" --no-legend | cut -c1-80
    ;;

  start|stop|status|restart)
    # The worker restarts beside the server: without it a release leaves the worker on the previous
    # code. The model proxy restarts with them when its unit exists: it runs code of the release
    # (the raw answers of the model are spooled by the proxy, GZDEV-426). The units of the T03
    # graph (getzilla-factory-t03*) are never touched here.
    systemctl "$1" getzilla-factory.service || true
    systemctl "$1" getzilla-factory-worker.service 2>/dev/null || true
    if [[ -f /etc/systemd/system/getzilla-factory-model-proxy.service ]]; then
      systemctl "$1" getzilla-factory-model-proxy.service 2>/dev/null || true
    fi
    sleep 4
    systemctl --no-pager --lines=0 status getzilla-factory.service getzilla-factory-worker.service \
      getzilla-factory-model-proxy.service 2>&1 \
      | grep -E "^(●|     Active)| Process" | cut -c1-120 || true
    # A diagnostic only: an absent directory must not hide the state of the units or end the stage.
    ls -l "$run_dir" 2>&1 | tail -n +2 || true
    case "$1" in start|restart) check_units_active ;; esac
    ;;
  *)
    sed -n '2,19p' "$0"
    exit 2 ;;
esac
