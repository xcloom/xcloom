#!/usr/bin/env bash
# Shared iOS Simulator lease helper for shell scripts (100% pure-Rust backend via
# `xcloom __sim-lease-helper`, zero Python dependency).
#
# Guarantees shared-machine safety under `set -euo pipefail`:
# - Acquires an exclusive per-UDID flock (`~/.cache/xcloom/sim-lease/<UDID>.lock`, 0700/0600)
#   held by a detached pure-Rust `kqueue(EVFILT_PROC, NOTE_EXIT)` watchdog BEFORE checking
#   CoreSimulator Shutdown state and THROUGH the end of any post-SIGKILL cleanup.
# - Auto-selects only stock native Shutdown iPhones (`device.name == devicetype.name` from
#   `xcrun simctl list devicetypes -j`, excluding iPhone Duo).
# - Uses the 3-tier portable boot resolver (`XCLOOM_SIM_BOOT_BIN` / `XCLOOM_SIM_BOOT_CMD` ->
#   PATH `sim-boot` -> `xcrun simctl boot` + `bootstatus -b` with one explicit stderr notice).
# - Holds zero extra file descriptors in the caller bash process (child processes like
#   `sleep 120` never delay shutdown on `kill -9`) and never clobbers caller stderr.
# - Verifies live `launchd_sim` `<pid>:<lstart>` boot-instance token before every shutdown and
#   never deletes another lease's state file (`lease_id` check).

_SIM_LEASE_HELPER_BIN=""
_SIM_LEASE_LEASE_ID=""
_SIM_LEASE_WATCHDOG_PID=""
_SIM_LEASE_HOLDER_PID=""
_SIM_LEASE_STATE_FILE=""
_SIM_LEASE_PREV_EXIT_TRAP=""
_SIM_LEASE_TRAP_INSTALLED=0

SIM_LEASE_UDID=""
SIM_LEASE_BACKEND=""
SIM_LEASE_BOOT_TOKEN=""
SIM_LEASE_ACTIVE=0

_sim_lease_resolve_xcloom_bin() {
  if [[ -n "${XCLOOM_BIN:-}" && -x "${XCLOOM_BIN}" ]]; then
    printf '%s\n' "${XCLOOM_BIN}"
    return 0
  fi

  local script_dir repo_root cand
  script_dir="$(cd "$(dirname "${BASH_SOURCE[0]}")" && pwd)"
  repo_root="$(cd "${script_dir}/../.." && pwd)"

  for cand in \
    "${CARGO_TARGET_DIR:+${CARGO_TARGET_DIR}/debug/xcloom}" \
    "${CARGO_TARGET_DIR:+${CARGO_TARGET_DIR}/release/xcloom}" \
    "${repo_root}/target/debug/xcloom" \
    "${repo_root}/target/release/xcloom"
  do
    if [[ -n "${cand}" && -x "${cand}" ]]; then
      printf '%s\n' "${cand}"
      return 0
    fi
  done

  if command -v xcloom >/dev/null 2>&1; then
    command -v xcloom
    return 0
  fi

  printf 'sim-lease: unable to locate `xcloom` binary (build `xcloom` or set XCLOOM_BIN)\n' >&2
  return 1
}

_sim_lease_extract_exit_trap() {
  local raw
  raw="$(trap -p EXIT 2>/dev/null || true)"
  if [[ -z "${raw}" ]]; then
    return 0
  fi
  raw="${raw#trap -- \'}"
  raw="${raw%\' EXIT}"
  raw="${raw//\'\\\'\'/\'}"
  printf '%s' "${raw}"
}

_sim_lease_on_exit() {
  local rc=$?
  sim_lease_release || true
  if [[ -n "${_SIM_LEASE_PREV_EXIT_TRAP:-}" ]]; then
    eval "${_SIM_LEASE_PREV_EXIT_TRAP}" || true
  fi
  return "${rc}"
}

_sim_lease_install_exit_trap() {
  if [[ "${_SIM_LEASE_TRAP_INSTALLED:-0}" -eq 1 ]]; then
    return 0
  fi
  local existing
  existing="$(_sim_lease_extract_exit_trap)"
  if [[ "${existing}" != *"_sim_lease_on_exit"* ]]; then
    _SIM_LEASE_PREV_EXIT_TRAP="${existing}"
  fi
  trap '_sim_lease_on_exit' EXIT
  _SIM_LEASE_TRAP_INSTALLED=1
}

sim_lease_release() {
  local udid="${SIM_LEASE_UDID:-}"
  local lease_id="${_SIM_LEASE_LEASE_ID:-}"
  local state_file="${_SIM_LEASE_STATE_FILE:-}"
  local boot_token="${SIM_LEASE_BOOT_TOKEN:-}"
  local wd_pid="${_SIM_LEASE_WATCHDOG_PID:-0}"
  local holder_pid="${_SIM_LEASE_HOLDER_PID:-}"
  local helper_bin="${_SIM_LEASE_HELPER_BIN:-}"

  SIM_LEASE_ACTIVE=0
  _SIM_LEASE_LEASE_ID=""
  _SIM_LEASE_WATCHDOG_PID=""
  _SIM_LEASE_HOLDER_PID=""
  _SIM_LEASE_STATE_FILE=""

  if [[ -n "${holder_pid}" && "${holder_pid}" -gt 1 ]] && kill -0 "${holder_pid}" 2>/dev/null; then
    kill -TERM "${holder_pid}" 2>/dev/null || true
    local rc=0
    wait "${holder_pid}" 2>/dev/null || rc=$?
    return "${rc}"
  fi

  if [[ -z "${udid}" || -z "${lease_id}" || -z "${state_file}" ]]; then
    return 0
  fi
  if [[ -z "${helper_bin}" || ! -x "${helper_bin}" ]]; then
    helper_bin="$(_sim_lease_resolve_xcloom_bin)" || return 1
  fi

  local -a rel_cmd=(
    "${helper_bin}" __sim-lease-helper release
    --protocol 1
    --udid "${udid}"
    --lease-id "${lease_id}"
    --state-file "${state_file}"
    --watchdog-pid "${wd_pid:-0}"
  )
  if [[ -n "${boot_token}" ]]; then
    rel_cmd+=(--boot-token "${boot_token}")
  fi
  "${rel_cmd[@]}"
}

sim_lease_acquire() {
  local explicit_udid="${1:-${XCLOOM_SIM_UDID:-${XCLOOM_ORACLE_SIM_UDID:-}}}"
  local helper_bin
  helper_bin="$(_sim_lease_resolve_xcloom_bin)" || return 1
  _SIM_LEASE_HELPER_BIN="${helper_bin}"

  local ready_dir=""
  ready_dir="$(umask 077 && mktemp -d)" || return 1
  local ready_file="${ready_dir}/ready.env"

  local -a acq_cmd=(
    "${helper_bin}" __sim-lease-helper acquire
    --protocol 1
    --owner-pid "$$"
    --hold
    --ready-file "${ready_file}"
  )
  if [[ -n "${explicit_udid}" ]]; then
    acq_cmd+=(--udid "${explicit_udid}")
  fi
  local lock_dir_override="${XCLOOM_SIM_LEASE_DIR:-${XCLOOM_SIM_LEASE_LOCK_DIR:-}}"
  if [[ -n "${lock_dir_override}" ]]; then
    acq_cmd+=(--lock-dir "${lock_dir_override}")
  fi

  # Run the helper in --hold mode tied to this shell's lifetime so THIS helper retains the parent
  # end of the shared open-file-description flock fd (killing the watchdog alone never drops the
  # lock while this script is alive), while keeping zero extra fds open in the caller shell.
  "${acq_cmd[@]}" </dev/null >/dev/null &
  local holder_pid=$!

  while [[ ! -s "${ready_file}" ]]; do
    if ! kill -0 "${holder_pid}" 2>/dev/null; then
      break
    fi
    sleep 0.05
  done

  if [[ ! -s "${ready_file}" ]]; then
    local rc=1
    wait "${holder_pid}" 2>/dev/null || rc=$?
    rm -rf "${ready_dir}"
    return "${rc}"
  fi

  local out=""
  out="$(cat "${ready_file}")"
  rm -rf "${ready_dir}"

  local parsed_udid="" parsed_backend="" parsed_token="" parsed_lease_id="" parsed_wd_pid="" parsed_state_file=""
  local line
  while IFS= read -r line; do
    case "${line}" in
      UDID=*) parsed_udid="${line#UDID=}" ;;
      BACKEND=*) parsed_backend="${line#BACKEND=}" ;;
      TOKEN=*) parsed_token="${line#TOKEN=}" ;;
      LEASE_ID=*) parsed_lease_id="${line#LEASE_ID=}" ;;
      WATCHDOG_PID=*) parsed_wd_pid="${line#WATCHDOG_PID=}" ;;
      STATE_FILE=*) parsed_state_file="${line#STATE_FILE=}" ;;
    esac
  done <<< "${out}"

  if [[ -z "${parsed_udid}" || -z "${parsed_lease_id}" || -z "${parsed_wd_pid}" || -z "${parsed_state_file}" ]]; then
    kill -TERM "${holder_pid}" 2>/dev/null || true
    wait "${holder_pid}" 2>/dev/null || true
    printf 'sim-lease: malformed acquire receipt from %s\n' "${helper_bin}" >&2
    return 1
  fi

  SIM_LEASE_UDID="${parsed_udid}"
  SIM_LEASE_BACKEND="${parsed_backend}"
  SIM_LEASE_BOOT_TOKEN="${parsed_token}"
  _SIM_LEASE_LEASE_ID="${parsed_lease_id}"
  _SIM_LEASE_WATCHDOG_PID="${parsed_wd_pid}"
  _SIM_LEASE_HOLDER_PID="${holder_pid}"
  _SIM_LEASE_STATE_FILE="${parsed_state_file}"
  SIM_LEASE_ACTIVE=1

  export SIM_LEASE_UDID SIM_LEASE_BACKEND SIM_LEASE_BOOT_TOKEN SIM_LEASE_ACTIVE
  _sim_lease_install_exit_trap
  return 0
}

# Resolve the machine's simulator boot queue for scripts that must never boot with a raw
# `xcrun simctl boot`: `XCLOOM_SIM_BOOT_CMD` (whitespace-separated argv containing a `{udid}`
# placeholder; the JSON-array form is for the Rust resolver only) or a `sim-boot` executable on
# `PATH`. Sets SIM_BOOT_QUEUE_ARGV and returns 0, or prints why to stderr and returns 1.
sim_boot_queue_resolve() {
  SIM_BOOT_QUEUE_ARGV=()
  local raw="${XCLOOM_SIM_BOOT_CMD:-}"
  if [[ -n "${raw//[[:space:]]/}" ]]; then
    if [[ "${raw#"${raw%%[![:space:]]*}"}" == \[* ]]; then
      printf 'sim-boot queue: XCLOOM_SIM_BOOT_CMD is a JSON array; shell scripts need the whitespace-separated form\n' >&2
      return 1
    fi
    read -r -a SIM_BOOT_QUEUE_ARGV <<<"${raw}"
    if [[ "${raw}" != *"{udid}"* ]]; then
      printf 'sim-boot queue: XCLOOM_SIM_BOOT_CMD must contain a {udid} placeholder: %s\n' "${raw}" >&2
      return 1
    fi
    if ! command -v "${SIM_BOOT_QUEUE_ARGV[0]}" >/dev/null 2>&1; then
      printf 'sim-boot queue: XCLOOM_SIM_BOOT_CMD program %s is not an executable on PATH\n' "${SIM_BOOT_QUEUE_ARGV[0]}" >&2
      return 1
    fi
    return 0
  fi
  local found=""
  if found="$(command -v sim-boot 2>/dev/null)" && [[ -n "${found}" ]]; then
    SIM_BOOT_QUEUE_ARGV=("${found}" "{udid}")
    return 0
  fi
  printf 'sim-boot queue: set XCLOOM_SIM_BOOT_CMD (argv with {udid}) or put sim-boot on PATH; refusing a raw xcrun simctl boot\n' >&2
  return 1
}

# Boot <udid> through the queue resolved by sim_boot_queue_resolve (call that first).
sim_boot_queue_run() {
  local udid="$1"
  local -a argv=()
  local arg
  for arg in "${SIM_BOOT_QUEUE_ARGV[@]}"; do
    argv+=("${arg//\{udid\}/${udid}}")
  done
  "${argv[@]}"
}
