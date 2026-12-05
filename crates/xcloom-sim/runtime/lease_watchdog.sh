LEASE_FILE="$1"
UDID="$2"
EXPECTED_ACQ="${3:-}"
EXPECTED_OWNER="${4:-}"
field() { sed -n "s/.*\"$1\":[[:space:]]*\([0-9a-z][0-9a-z]*\).*/\1/p" "$LEASE_FILE" | head -n 1; }
if [ -z "$EXPECTED_ACQ" ] && [ -f "$LEASE_FILE" ]; then
    EXPECTED_ACQ=$(field acquired_at_epoch_secs)
fi
if [ -z "$EXPECTED_OWNER" ] && [ -f "$LEASE_FILE" ]; then
    EXPECTED_OWNER=$(field owner_pid)
fi
EXPECTED_LSTART=""
if [ -n "$EXPECTED_OWNER" ] && [ "$EXPECTED_OWNER" != "0" ]; then
    EXPECTED_LSTART=$(/bin/ps -o lstart= -p "$EXPECTED_OWNER" 2>/dev/null | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
fi
owner_dead() {
    OWNER_PID="$1"
    [ -n "$OWNER_PID" ] && [ "$OWNER_PID" != "0" ] || return 1
    if ! kill -0 "$OWNER_PID" 2>/dev/null; then
        return 0
    fi
    STAT=$(/bin/ps -o stat= -p "$OWNER_PID" 2>/dev/null | tr -d '[:space:]')
    case "$STAT" in
        ""|Z*) return 0 ;;
    esac
    if [ -n "$EXPECTED_LSTART" ]; then
        CUR_LSTART=$(/bin/ps -o lstart= -p "$OWNER_PID" 2>/dev/null | sed 's/^[[:space:]]*//;s/[[:space:]]*$//')
        if [ -z "$CUR_LSTART" ] || [ "$CUR_LSTART" != "$EXPECTED_LSTART" ]; then
            return 0
        fi
    fi
    return 1
}
LOCK_FILE="$(dirname "$LEASE_FILE")/.boot-gate.lock"
LOCKED_REAP_CMD='
LEASE_FILE="$1"; UDID="$2"; EXP_ACQ="$3"; EXP_OWN="$4"; EXP_LS="$5"
[ -f "$LEASE_FILE" ] && [ ! -L "$LEASE_FILE" ] || exit 0
field() { sed -n "s/.*\"$1\":[[:space:]]*\([0-9a-z][0-9a-z]*\).*/\1/p" "$LEASE_FILE" | head -n 1; }
CUR_ACQ=$(field acquired_at_epoch_secs)
OWNER_PID=$(field owner_pid)
if [ -n "$EXP_ACQ" ] && [ "$CUR_ACQ" != "$EXP_ACQ" ]; then
    exit 0
fi
if [ -n "$EXP_OWN" ] && [ "$OWNER_PID" != "$EXP_OWN" ]; then
    exit 0
fi
DEAD=0
if [ -n "$OWNER_PID" ] && [ "$OWNER_PID" != "0" ]; then
    if ! kill -0 "$OWNER_PID" 2>/dev/null; then
        DEAD=1
    else
        ST=$(/bin/ps -o stat= -p "$OWNER_PID" 2>/dev/null | tr -d "[:space:]")
        case "$ST" in ""|Z*) DEAD=1 ;; esac
        if [ "$DEAD" = "0" ] && [ -n "$EXP_LS" ]; then
            CLS=$(/bin/ps -o lstart= -p "$OWNER_PID" 2>/dev/null | sed "s/^[[:space:]]*//;s/[[:space:]]*$//")
            if [ -z "$CLS" ] || [ "$CLS" != "$EXP_LS" ]; then
                DEAD=1
            fi
        fi
    fi
fi
CUR_EXP=$(field expires_at_epoch_secs)
NOW=$(date +%s)
EXPIRED=0
if [ -n "$CUR_EXP" ] && [ "$NOW" -ge "$CUR_EXP" ]; then
    EXPIRED=1
fi
if [ "$DEAD" = "0" ] && [ "$EXPIRED" = "0" ]; then
    exit 10
fi
if [ "$(field booted_by_xcloom)" = "true" ]; then
    if [ -n "${XCLOOM_WATCHDOG_SHUTDOWN_BIN:-}" ]; then
        "$XCLOOM_WATCHDOG_SHUTDOWN_BIN" "$UDID" >/dev/null 2>&1 || true
    else
        /usr/bin/xcrun simctl shutdown "$UDID" >/dev/null 2>&1 || true
        PLIST_DIR="/private/var/tmp/com.apple.CoreSimulator.SimDevice.${UDID}"
        if [ -f "$PLIST_DIR/disabled.plist.xcloom-orig" ]; then
            mv -f "$PLIST_DIR/disabled.plist.xcloom-orig" "$PLIST_DIR/disabled.plist" 2>/dev/null || true
            rm -f "$PLIST_DIR/.xcloom-no-orig" 2>/dev/null || true
        elif [ -e "$PLIST_DIR/.xcloom-no-orig" ]; then
            rm -f "$PLIST_DIR/disabled.plist" "$PLIST_DIR/.xcloom-no-orig" 2>/dev/null || true
        fi
    fi
fi
rm -f "$LEASE_FILE"
exit 0
'
reap_locked() {
    if command -v flock >/dev/null 2>&1; then
        flock "$LOCK_FILE" /bin/sh -c "$LOCKED_REAP_CMD" xcloom-reap "$LEASE_FILE" "$UDID" "$EXPECTED_ACQ" "$EXPECTED_OWNER" "$EXPECTED_LSTART"
        RC=$?
    elif [ -x /usr/bin/perl ]; then
        /usr/bin/perl -e '
            use Fcntl qw(:flock);
            my $lock = shift @ARGV;
            open(my $fh, "+>>", $lock) or exit 1;
            flock($fh, LOCK_EX) or exit 1;
            my $rc = system(@ARGV);
            exit(($rc == -1) ? 1 : ($rc >> 8));
        ' "$LOCK_FILE" /bin/sh -c "$LOCKED_REAP_CMD" xcloom-reap "$LEASE_FILE" "$UDID" "$EXPECTED_ACQ" "$EXPECTED_OWNER" "$EXPECTED_LSTART"
        RC=$?
    else
        /bin/sh -c "$LOCKED_REAP_CMD" xcloom-reap "$LEASE_FILE" "$UDID" "$EXPECTED_ACQ" "$EXPECTED_OWNER" "$EXPECTED_LSTART"
        RC=$?
    fi
    if [ "$RC" = "10" ]; then
        return 1
    fi
    exit 0
}
while [ -f "$LEASE_FILE" ]; do
    CUR_ACQ=$(field acquired_at_epoch_secs)
    OWNER_PID=$(field owner_pid)
    if [ -n "$EXPECTED_ACQ" ] && [ "$CUR_ACQ" != "$EXPECTED_ACQ" ]; then
        exit 0
    fi
    if [ -n "$EXPECTED_OWNER" ] && [ "$OWNER_PID" != "$EXPECTED_OWNER" ]; then
        exit 0
    fi
    if owner_dead "$OWNER_PID"; then
        reap_locked || true
    fi
    EXP=$(field expires_at_epoch_secs)
    NOW=$(date +%s)
    if [ -n "$EXP" ] && [ "$NOW" -ge "$EXP" ]; then
        reap_locked || true
    fi
    sleep "${XCLOOM_WATCHDOG_POLL_SECS:-1}"
done
exit 0
