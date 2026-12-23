#@ Installs the guest half of Vibe's host/guest protocols; piped into bash at every boot (see `run_vm`).
#@ Everything lives in /run and in transient units, so nothing persists on the disk and the guest always matches the host binary.
mkdir -p /run/vibe

#@ Apply host terminal sizes, which arrive as "ROWS COLS" lines on the second serial port, to the console.
cat >/run/vibe/resize <<'EOF'
while read -r rows cols; do
  stty -F /dev/hvc0 rows "$rows" cols "$cols"
done < /dev/hvc1
EOF

for service in /run/vibe/*; do
  systemd-run --quiet --unit="vibe-${service##*/}" -p Restart=always -p RestartSec=1 bash "$service"
done
