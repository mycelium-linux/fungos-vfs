#!/bin/sh
# Disposable Linux FUSE metadata/readdir benchmark.
#
# The fixture is a private temporary root and CAS; this does not touch a real
# Desktop, Studio, or the machine's shared content store. Mounting FUSE needs
# CAP_SYS_ADMIN and is therefore run with sudo when invoked as a normal user.
set -eu
ROOT=$(CDPATH= cd -- "$(dirname -- "$0")/.." && pwd)
FUSE_BIN=${FUSE_BIN:-"$ROOT/target/release/fungos-vfs-fuse"}
VFS_BIN=${VFS_BIN:-fungos-vfs}
TMP=${TMPDIR:-/tmp}/fuse-perf.$$
SRC="$TMP/src"
ROOTDIR="$TMP/root"
CAS="$TMP/cas"
MNT="$TMP/mnt"
SUDO=
[ "$(id -u)" -eq 0 ] || SUDO="sudo -n"

cleanup() {
  $SUDO fusermount3 -u "$MNT" 2>/dev/null || true
  rm -rf "$TMP"
}
trap cleanup EXIT HUP INT TERM

mkdir -p "$SRC"
for d in $(seq -w 0 49); do
  mkdir -p "$SRC/dir-$d"
  for f in $(seq -w 0 99); do
    printf 'seed %s/%s\n' "$d" "$f" > "$SRC/dir-$d/file-$f.txt"
  done
done
"$VFS_BIN" --root "$ROOTDIR" --cas "$CAS" ingest "$SRC" --prefix artifacts/bulk --mode all --no-policy >/dev/null
mkdir -p "$MNT"
$SUDO env FUNGOS_VFS_CAS="$CAS" HOME=/home/ajmwagar "$FUSE_BIN" \
  --root "$ROOTDIR" --mount "$MNT" --allow-other >"$TMP/mount.log" 2>&1 &
SPID=$!
for _ in $(seq 1 100); do mountpoint -q "$MNT" && break; sleep 0.05; done
sleep 0.3
FPID=$(pgrep -P "$SPID" -x fungos-vfs-fuse | head -1)
[ -n "$FPID" ] || { cat "$TMP/mount.log" >&2; exit 1; }

stat_ticks() { $SUDO awk '{print $14+$15}' "/proc/$FPID/stat"; }
rchar() { $SUDO awk '/^rchar:/{print $2}' "/proc/$FPID/io"; }

P="$MNT/artifacts/bulk/dir-00/file-00.txt"
echo "binary=$FUSE_BIN"
echo "mtime_1=$(stat -c %y "$P")"
sleep 1.1
echo "mtime_2=$(stat -c %y "$P")"
sleep 1.1
echo "mtime_3=$(stat -c %y "$P")"

echo "--- idle ---"
T0=$(stat_ticks); R0=$(rchar)
sleep 2
T1=$(stat_ticks); R1=$(rchar)
echo "idle_2s fuse_cpu_ticks=$((T1-T0)) db_rchar_delta=$((R1-R0))"

echo "--- cold/warm traversal ---"
/usr/bin/time -f 'find_cold elapsed=%e user=%U sys=%S' find "$MNT/artifacts/bulk" -type f -printf '' 2>&1
/usr/bin/time -f 'find_warm elapsed=%e user=%U sys=%S' find "$MNT/artifacts/bulk" -type f -printf '' 2>&1

T0=$(stat_ticks); R0=$(rchar)
/usr/bin/time -f 'stat1000_distinct elapsed=%e user=%U sys=%S' sh -c '
  n=0
  while [ "$n" -lt 1000 ]; do
    d=$(printf %02d $((n/100))); f=$(printf %02d $((n%100)))
    stat -c %s "$1/dir-$d/file-$f.txt" >/dev/null
    n=$((n+1))
  done' sh "$MNT/artifacts/bulk" 2>&1
T1=$(stat_ticks); R1=$(rchar)
echo "stat1000_distinct fuse_cpu_ticks=$((T1-T0)) db_rchar_delta=$((R1-R0))"

T0=$(stat_ticks); R0=$(rchar)
/usr/bin/time -f 'readdir100_bulk elapsed=%e user=%U sys=%S' sh -c '
  n=0
  while [ "$n" -lt 100 ]; do ls "$1" >/dev/null; n=$((n+1)); done' sh "$MNT/artifacts/bulk" 2>&1
T1=$(stat_ticks); R1=$(rchar)
echo "readdir100_bulk fuse_cpu_ticks=$((T1-T0)) db_rchar_delta=$((R1-R0))"

echo "network_bytes=0 (no hydrator configured)"
