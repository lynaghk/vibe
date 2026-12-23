#@ Installs the guest half of Vibe's host/guest protocols; piped into bash at every boot (see `run_vm`).
#@ Everything lives in /run and in transient units, so nothing persists on the disk and the guest always matches the host binary.
mkdir -p /run/vibe

#@ Apply host terminal sizes, which arrive as "ROWS COLS" lines on the second serial port, to the console.
cat >/run/vibe/resize <<'EOF'
while read -r rows cols; do
  stty -F /dev/hvc0 rows "$rows" cols "$cols"
done < /dev/hvc1
EOF

#@ Report memory usage to the host, which reclaims idle memory via a balloon device (see src/memory.rs).
cat >/run/vibe/memory <<'EOF'
exec <>/dev/hvc2 >&0
stty -echo
while true; do
  compacted=0
  if read -r -t 1 _; then
    echo 1 > /proc/sys/vm/compact_memory
    compacted=1
  elif (( $? <= 128 )); then
    exit 1 #@ The read failed rather than timed out.
  fi
  awk -v compacted="$compacted" '
    /^MemFree/ { free = $2 }
    /^MemAvailable/ { available = $2 }
    /\// { load = $1 }
    END { print free, available, load, compacted }
  ' /proc/meminfo /proc/loadavg
done
EOF

for service in /run/vibe/*; do
  systemd-run --quiet --unit="vibe-${service##*/}" -p Restart=always -p RestartSec=1 bash "$service"
done
