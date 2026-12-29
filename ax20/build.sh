#!/bin/bash
# Build a static dropbearmulti for the TP-Link Archer AX20 v1.
#
#   ZIG=/path/to/zig ax20/build.sh [arm|native]
#
# "native" builds the same configuration for x86_64, for testing on a PC.
# Output goes to build-ax20/<target>/
#
# ZIG may be zig.exe when run from WSL. It can't read \\wsl.localhost paths, so
# then also set STAGE to a directory under /mnt/c to compile in.
set -e
export ZIG="${ZIG:-zig}"
TARGET="${1:-arm}"
SRC="$(cd "$(dirname "$0")/.." && pwd)"

case "$TARGET" in
	arm) HOST=arm-linux-musleabi; ZFLAGS="-target arm-linux-musleabi -mcpu=cortex_a7" ;;
	native) HOST=x86_64-linux-musl; ZFLAGS="-target x86_64-linux-musl" ;;
	*) echo "usage: $0 [arm|native]" >&2; exit 1 ;;
esac
"$ZIG" version >/dev/null || { echo "zig not found, set ZIG=" >&2; exit 1; }

FINAL="$SRC/build-ax20/$TARGET"
mkdir -p "$FINAL"
if [ -n "$STAGE" ]; then
	WORK="$STAGE/$TARGET"
	mkdir -p "$WORK/build-ax20/$TARGET"
	rsync -a --exclude=.git --exclude=/build-ax20 "$SRC/" "$WORK/"
else
	WORK="$SRC"
fi
OUT="$WORK/build-ax20/$TARGET"
mkdir -p "$OUT/tools"
cd "$OUT"
printf '#!/bin/sh\nexec "$ZIG" cc %s "$@"\n' "$ZFLAGS" > tools/cc
printf '#!/bin/sh\nexec "$ZIG" ar "$@"\n' > tools/ar
printf '#!/bin/sh\nexec "$ZIG" ranlib "$@"\n' > tools/ranlib
chmod +x tools/*
export PATH="$OUT/tools:$PATH"

# Relative paths only, so that a Windows zig.exe can follow them
[ -f Makefile ] || ../../configure --host="$HOST" --enable-static \
	--enable-bundled-libtom --disable-zlib \
	--disable-lastlog --disable-utmp --disable-utmpx \
	--disable-wtmp --disable-wtmpx \
	CC=cc AR=ar RANLIB=ranlib STRIP=true CFLAGS=-O2 LDFLAGS=-s
make -j"${JOBS:-$(nproc)}" PROGRAMS="dropbear dbclient dropbearkey scp" MULTI=1
[ "$OUT" = "$FINAL" ] || cp "$OUT/dropbearmulti" "$FINAL/"
ls -l "$FINAL/dropbearmulti"
