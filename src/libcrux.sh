#!/bin/sh
# Unified extraction script for libcrux primitives (ML-KEM-768, ML-DSA, SHA-3).
# Produces:
#   src/libcrux_core.h     (shared runtime, constant-time ops, SHA-3, ML-KEM core types)
#   src/libcrux_core.c     (shared runtime, constant-time ops, and SHA-3 implementation)
#   src/libcrux_mlkem768.h (ML-KEM-768 declarations)
#   src/libcrux_mlkem768.c (ML-KEM-768 implementation)
#   src/libcrux_mldsa.h    (ML-DSA-44 and ML-DSA-87 declarations)
#   src/libcrux_mldsa.c    (ML-DSA-44 and ML-DSA-87 implementation)

set -eu

if [ $# -ne 0 ]; then
	echo "Usage: $0" >&2
	exit 2
fi

SCRIPT_DIR="$(cd "$(dirname "$0")" && pwd)"
LIBCRUX_REPO="https://github.com/celabshq/libcrux.git"
LIBCRUX_COMMIT="db63f7aa9eaa6f44d5c94450b0e4f1dcbe9e67af"

WORKDIR="$(mktemp -d "${TMPDIR:-/tmp}/libcrux.XXXXXX")"
trap 'rm -rf "${WORKDIR}"' EXIT

if [ -n "${LIBCRUX_DIR:-}" ]; then
	REPO_DIR="${LIBCRUX_DIR}"
	ACTUAL_COMMIT="$(git -C "${REPO_DIR}" rev-parse HEAD)"
	if [ "${ACTUAL_COMMIT}" != "${LIBCRUX_COMMIT}" ]; then
		echo "LIBCRUX_DIR commit ${ACTUAL_COMMIT} != expected ${LIBCRUX_COMMIT}" >&2
		exit 1
	fi
else
	REPO_DIR="${WORKDIR}/libcrux"
	git init -q "${REPO_DIR}"
	git -C "${REPO_DIR}" remote add origin "${LIBCRUX_REPO}"
	git -C "${REPO_DIR}" fetch -q --depth=1 origin "${LIBCRUX_COMMIT}"
	git -C "${REPO_DIR}" checkout -q --detach FETCH_HEAD
fi

COMB_DIR="${REPO_DIR}/combined_extraction/c"
LICENSE_FILE="${REPO_DIR}/LICENSE-MIT"
test -d "${COMB_DIR}" || { echo "Missing ${COMB_DIR}" >&2; exit 1; }
test -f "${LICENSE_FILE}" || { echo "Missing ${LICENSE_FILE}" >&2; exit 1; }

python3 - "${COMB_DIR}" "${LICENSE_FILE}" "${SCRIPT_DIR}" "${LIBCRUX_COMMIT}" <<'PY'
import pathlib
import re
import sys

comb_dir = pathlib.Path(sys.argv[1])
license_file = pathlib.Path(sys.argv[2])
out_dir = pathlib.Path(sys.argv[3])
commit = sys.argv[4]

LOCAL_INCLUDE_RE = re.compile(r'^\s*#\s*include\s*"([^"]+)"\s*$')
PRAGMA_ONCE_RE = re.compile(r'^\s*#\s*pragma\s+once\s*$')

CORE_HEADER_FILES = [
	# KaRaMeL and Eurydice runtime headers
	"karamel/krml/internal/target.h",
	"karamel/krml/lowstar_endianness.h",
	"eurydice_glue.h",
	# Combined core types and helpers
	"combined_core.h",
	"internal/combined_core.h",
	# Constant-time operations and barriers
	"libcrux_ct_ops.h",
	"intrinsics/libcrux_ct_barrier.h",
	# SHA-3
	"libcrux_sha3_portable.h",
	"internal/libcrux_sha3_portable.h",
	# Shared ML-KEM core types
	"libcrux_mlkem_core.h",
	"internal/libcrux_mlkem_core.h",
]

CORE_IMPL_FILES = [
	"combined_core.c",
	"libcrux_ct_ops.c",
	"libcrux_sha3_portable.c",
]

MLKEM768_HEADER_FILES = [
	"libcrux_mlkem_portable.h",
	"internal/libcrux_mlkem_portable.h",
	"internal/libcrux_mlkem_common.h",
	"libcrux_mlkem768_portable.h",
]

MLKEM768_IMPL_FILES = [
	"libcrux_mlkem_core.c",
	"libcrux_mlkem_portable.c",
	"libcrux_mlkem768_portable.c",
]

MLDSA_COMMON_HEADER_FILES = [
	"libcrux_mldsa_core.h",
	"internal/libcrux_mldsa_core.h",
	"libcrux_mldsa_portable.h",
]

MLDSA44_HEADER_FILES = [
	"libcrux_mldsa44_portable.h",
]

MLDSA87_HEADER_FILES = [
	"libcrux_mldsa87_portable.h",
]

MLDSA_COMMON_IMPL_FILES = [
	"libcrux_mldsa_core.c",
	"libcrux_mldsa_portable.c",
]

MLDSA44_IMPL_FILES = [
	"libcrux_mldsa44_portable.c",
]

MLDSA87_IMPL_FILES = [
	"libcrux_mldsa87_portable.c",
]

PRAGMA_PUSH = """#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic push
#pragma GCC diagnostic ignored "-Wunused-parameter"
#pragma GCC diagnostic ignored "-Wunused-function"
#pragma GCC diagnostic ignored "-Wunused-variable"
#endif
"""

PRAGMA_POP = """#if defined(__GNUC__) || defined(__clang__)
#pragma GCC diagnostic pop
#endif
"""


def format_license_banner() -> str:
	lic_lines = []
	for line in license_file.read_text(encoding="utf-8").splitlines():
		if line:
			lic_lines.append(" * " + line)
		else:
			lic_lines.append(" *")
	lic_body = "\n".join(lic_lines)
	return f"""/*
 * Generated automatically by src/libcrux.sh from celabshq/libcrux
 * commit {commit} (combined_extraction/c).
 * Do not edit manually.
 *
 * libcrux is dual-licensed under Apache-2.0 OR MIT; integrated here under MIT:
 *
{lic_body}
 */
"""


def read_filtered(rel_path: str) -> str:
	src = (comb_dir / rel_path).read_text(encoding="utf-8")
	lines = []
	for line in src.splitlines():
		if PRAGMA_ONCE_RE.match(line):
			continue
		m = LOCAL_INCLUDE_RE.match(line)
		if m:
			lines.append(f'/* amalgamated: #include "{m.group(1)}" */')
			continue
		lines.append(line.rstrip())
	return (
		f"\n/* === BEGIN {rel_path} === */\n"
		+ "\n".join(lines)
		+ f"\n/* === END {rel_path} === */\n"
	)


banner = format_license_banner()

# 1. src/libcrux_core.h
core_hdr = [
	banner,
	"""#ifndef DROPBEAR_LIBCRUX_CORE_H_
#define DROPBEAR_LIBCRUX_CORE_H_

#if defined(__STDC_VERSION__) && __STDC_VERSION__ >= 201112L && __STDC_VERSION__ < 202311L
#include <stdalign.h>
#endif
""",
]
for f in CORE_HEADER_FILES:
	if f == "karamel/krml/lowstar_endianness.h":
		core_hdr.append("""
#if defined(__APPLE__)
#undef htole16
#undef le16toh
#undef htobe16
#undef be16toh
#undef htole32
#undef le32toh
#undef htobe32
#undef be32toh
#undef htole64
#undef le64toh
#undef htobe64
#undef be64toh
#endif
""")
	core_hdr.append(read_filtered(f))
core_hdr.append("\n#endif /* DROPBEAR_LIBCRUX_CORE_H_ */\n")
(out_dir / "libcrux_core.h").write_text("".join(core_hdr), encoding="utf-8")

# 2. src/libcrux_core.c
core_src = [
	banner,
	"""#ifndef LIBCRUX_STANDALONE
#include "includes.h"
#endif

#if DROPBEAR_MLKEM768 || DROPBEAR_MLDSA44_DEP || DROPBEAR_MLDSA87_DEP

""",
	PRAGMA_PUSH,
	'\n#include "libcrux_core.h"\n',
]
for f in CORE_IMPL_FILES:
	core_src.append(read_filtered(f))
core_src.append(
	"\n" + PRAGMA_POP
	+ "\n#endif /* DROPBEAR_MLKEM768 || DROPBEAR_MLDSA44_DEP || DROPBEAR_MLDSA87_DEP */\n"
)
(out_dir / "libcrux_core.c").write_text("".join(core_src), encoding="utf-8")

# 3. src/libcrux_mlkem768.h
mlkem_hdr = [
	banner,
	"""#ifndef DROPBEAR_LIBCRUX_MLKEM768_H_
#define DROPBEAR_LIBCRUX_MLKEM768_H_

#include "libcrux_core.h"
""",
]
for f in MLKEM768_HEADER_FILES:
	mlkem_hdr.append(read_filtered(f))
mlkem_hdr.append("\n#endif /* DROPBEAR_LIBCRUX_MLKEM768_H_ */\n")
(out_dir / "libcrux_mlkem768.h").write_text("".join(mlkem_hdr), encoding="utf-8")

# 4. src/libcrux_mlkem768.c
mlkem_src = [
	banner,
	"""#ifndef LIBCRUX_STANDALONE
#include "includes.h"
#endif

#if DROPBEAR_MLKEM768

""",
	PRAGMA_PUSH,
	'\n#include "libcrux_mlkem768.h"\n',
]
for f in MLKEM768_IMPL_FILES:
	mlkem_src.append(read_filtered(f))
mlkem_src.append("\n" + PRAGMA_POP + "\n#endif /* DROPBEAR_MLKEM768 */\n")
(out_dir / "libcrux_mlkem768.c").write_text("".join(mlkem_src), encoding="utf-8")

# 5. src/libcrux_mldsa.h
mldsa_hdr = [
	banner,
	"""#ifndef DROPBEAR_LIBCRUX_MLDSA_H_
#define DROPBEAR_LIBCRUX_MLDSA_H_

#include "libcrux_core.h"
""",
]
for f in MLDSA_COMMON_HEADER_FILES:
	mldsa_hdr.append(read_filtered(f))
mldsa_hdr.append("\n#if DROPBEAR_MLDSA44_DEP\n")
for f in MLDSA44_HEADER_FILES:
	mldsa_hdr.append(read_filtered(f))
mldsa_hdr.append("\n#endif /* DROPBEAR_MLDSA44_DEP */\n")
mldsa_hdr.append("\n#if DROPBEAR_MLDSA87_DEP\n")
for f in MLDSA87_HEADER_FILES:
	mldsa_hdr.append(read_filtered(f))
mldsa_hdr.append("\n#endif /* DROPBEAR_MLDSA87_DEP */\n")
mldsa_hdr.append("\n#endif /* DROPBEAR_LIBCRUX_MLDSA_H_ */\n")
(out_dir / "libcrux_mldsa.h").write_text("".join(mldsa_hdr), encoding="utf-8")

# 6. src/libcrux_mldsa.c
mldsa_src = [
	banner,
	"""#ifndef LIBCRUX_STANDALONE
#include "includes.h"
#endif

#if DROPBEAR_MLDSA44_DEP || DROPBEAR_MLDSA87_DEP

""",
	PRAGMA_PUSH,
	'\n#include "libcrux_mldsa.h"\n',
]
for f in MLDSA_COMMON_IMPL_FILES:
	mldsa_src.append(read_filtered(f))
mldsa_src.append("\n#if DROPBEAR_MLDSA44_DEP\n")
for f in MLDSA44_IMPL_FILES:
	mldsa_src.append(read_filtered(f))
mldsa_src.append("\n#endif /* DROPBEAR_MLDSA44_DEP */\n")
mldsa_src.append("\n#if DROPBEAR_MLDSA87_DEP\n")
for f in MLDSA87_IMPL_FILES:
	mldsa_src.append(read_filtered(f))
mldsa_src.append("\n#endif /* DROPBEAR_MLDSA87_DEP */\n")
mldsa_src.append(
	"\n" + PRAGMA_POP + "\n#endif /* DROPBEAR_MLDSA44_DEP || DROPBEAR_MLDSA87_DEP */\n"
)
(out_dir / "libcrux_mldsa.c").write_text("".join(mldsa_src), encoding="utf-8")
PY

echo "Generated libcrux headers and sources OK"
