#!/bin/sh
#
# Based on Dropbear's mlkem768.sh. Adapted for ML-DSA-44 by Ben Guzzardi.
#

WANT_LIBCRUX_REVISION='bdbc514c92784f52ed92097e2dfe82c2533df5d0'

FILES="
	libcrux/combined_extraction/c-header-only/karamel/krml/internal/target.h
	libcrux/combined_extraction/c-header-only/karamel/krml/lowstar_endianness.h
	libcrux/combined_extraction/c/eurydice_glue.h
	libcrux/combined_extraction/c-header-only/combined_core.h
	libcrux/combined_extraction/c-header-only/libcrux_sha3_portable.h
	libcrux/combined_extraction/c-header-only/libcrux_mlkem_core.h
	libcrux/combined_extraction/c-header-only/libcrux_mldsa_core.h
	libcrux/combined_extraction/c-header-only/libcrux_mldsa_portable.h
	libcrux/combined_extraction/c-header-only/libcrux_mldsa44_portable.h
"

START="$PWD"
die() {
	echo "$@" 1>&2
	exit 1
}

set -xeuo pipefail
test -d libcrux || git clone https://github.com/cryspen/libcrux
cd libcrux
test `git diff | wc -l` -ne 0 && die "tree has unstaged changes"
git fetch
git checkout -B extract 1>&2
git reset --hard $WANT_LIBCRUX_REVISION 1>&2
LIBCRUX_REVISION=`git rev-parse HEAD`
set +x

cd $START
(
printf '/*  $Open'; printf 'BSD$ */\n' # Sigh
echo
echo "/* Extracted from libcrux revision $LIBCRUX_REVISION */"
echo
echo '/*'
cat libcrux/LICENSE-MIT | sed 's/^/ * /;s/ *$//'
echo ' */'
echo
echo '#if !defined(__GNUC__) || (__GNUC__ < 2)'
echo '# define __attribute__(x)'
echo '#endif'
echo '#define KRML_MUSTINLINE inline'
echo '#define KRML_NOINLINE __attribute__((noinline, unused))'
echo '#define KRML_HOST_EPRINTF(...)'
echo '#define KRML_HOST_EXIT(x) dropbear_exit("mlkem")'
echo '#define KRML_UNION_CONSTRUCTOR(T)'
echo
echo '#include "dbutil.h"'

for i in $FILES; do
	echo "/* from $i */"
	# Changes to all files:
	#  - remove all includes, we inline everything required.
	#  - cleanup whitespace
	sed -e '/#include "/d' \
	    -e 's/[	 ]*$//' \
	    $i | \
	case "$i" in
	*/combined_extraction/c/eurydice_glue.h)
		# Replace endian functions with versions that work.
		# perl -0777 -pe 's/(static inline void core_num__u64_9__to_le_bytes.*\n)([^}]*\n)/\1  v = htole64(v);\n\2/' |
		# perl -0777 -pe 's/(static inline uint64_t core_num__u64_9__from_le_bytes.*?)return v;/\1return le64toh(v);/s' |
		# perl -0777 -pe 's/(static inline uint32_t core_num__u32_8__from_le_bytes.*?)return v;/\1return le32toh(v);/s'
		cat
		;;
	# Default: pass through.
	*)
		cat
		;;
	esac
done

echo
echo '/* rename some types to be a bit more ergonomic */'
echo '#define libcrux_uint8_32 Eurydice_arr_ec'
echo '#define libcrux_MLDSA44SigningKey libcrux_ml_dsa_ml_dsa_generic_ml_dsa_44_MLDSA44SigningKey'
echo '#define libcrux_MLDSA44VerificationKey libcrux_ml_dsa_ml_dsa_generic_ml_dsa_44_MLDSA44VerificationKey'
echo '#define libcrux_MLDSA44KeyPair libcrux_ml_dsa_ml_dsa_generic_ml_dsa_44_MLDSA44KeyPair'
echo '#define libcrux_mldsa44_generate_keypair libcrux_ml_dsa_ml_dsa_44_portable_generate_key_pair'
) > src/libcrux_mldsa.h