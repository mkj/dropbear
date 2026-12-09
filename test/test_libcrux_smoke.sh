#!/bin/sh
# Standalone compile/execution smoke test across all combinations of libcrux
# feature-gate macros.

set -eu

: "${CC:=cc}"

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
REPO_ROOT="$(cd "${SCRIPT_DIR}/.." && pwd)"
SMOKE_C="${SCRIPT_DIR}/test_libcrux_smoke.c"

MACROS="
DROPBEAR_MLKEM768
DROPBEAR_MLDSA44_DEP
DROPBEAR_MLDSA87_DEP
"

SOURCES="
${REPO_ROOT}/src/libcrux_core.c
${REPO_ROOT}/src/libcrux_mlkem768.c
${REPO_ROOT}/src/libcrux_mldsa.c
"

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/libcrux-smoke.XXXXXX")"
trap 'rm -rf "${WORKDIR}"' EXIT
SMOKE_BIN="${WORKDIR}/libcrux_smoke_check"

set -- ${MACROS}
COUNT=$#
TOTAL=1
I=0
while [ "${I}" -lt "${COUNT}" ]; do
	TOTAL=$((TOTAL * 2))
	I=$((I + 1))
done

MASK=0
while [ "${MASK}" -lt "${TOTAL}" ]; do
	FLAGS=""
	BIT=1
	for M in ${MACROS}; do
		if [ $(( (MASK / BIT) % 2 )) -ne 0 ]; then
			VAL=1
		else
			VAL=0
		fi
		FLAGS="${FLAGS} -D${M}=${VAL}"
		BIT=$((BIT * 2))
	done
	echo "Smoke testing:${FLAGS}" >&2
	${CC} -DLIBCRUX_STANDALONE -std=c11 -Os -Wall -Wextra -Werror \
		-I"${REPO_ROOT}/src" ${FLAGS} \
		"${SMOKE_C}" ${SOURCES} -o "${SMOKE_BIN}"
	"${SMOKE_BIN}"
	MASK=$((MASK + 1))
done

echo "All ${TOTAL} libcrux macro combinations PASSED"
