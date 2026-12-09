import subprocess
import tempfile

import pytest

keytypes = [
	"rsa", "rsa-4096",
	"ed25519",
	"ecdsa", "ecdsa-256", "ecdsa-384", "ecdsa-521",
	"mldsa44-ed25519", "mldsa87-p384",
	]

COMPOSITE_MLDSA_KEYTYPES = ("mldsa44-ed25519", "mldsa87-p384")

def parse_keytype(kt):
	if '-' in kt:
		base, suffix = kt.rsplit('-', 1)
		if suffix.isdigit():
			return (base, suffix)
	return (kt, None)

def dropbearkey_supports(dropbearkey, kt):
	p = subprocess.run([dropbearkey, '-h'], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True)
	return kt in (p.stdout + p.stderr)

def sshkeygen_supports(ssh_keygen, kt, tmp_path):
	probe = tmp_path / '_probe_ossh'
	p = subprocess.run(
		[ssh_keygen, '-t', kt, '-N', '', '-f', probe, '-q'],
		stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True,
	)
	for suf in ('', '.pub'):
		f = tmp_path / ('_probe_ossh' + suf)
		if f.exists():
			f.unlink()
	return p.returncode == 0

@pytest.mark.parametrize("keytype", keytypes)
@pytest.mark.parametrize("keyformat", [None, "PEM"])
def test_from_openssh(request, tmp_path, keytype, keyformat):
	"""
	Convert OpenSSH to Dropbear format,
	PEM and OpenSSH internal
	"""
	opt = request.config.option
	kt, keybits = parse_keytype(keytype)

	if kt == 'dss' and keyformat is None:
		pytest.skip("dss doesn't support openssh format")

	if kt in ("ed25519", *COMPOSITE_MLDSA_KEYTYPES) and keyformat == "PEM":
		# openssh 10.3 PEM fails for ed25519; composite ML-DSA has no PEM format
		pytest.skip(f"{kt} doesn't support PEM format")

	if not dropbearkey_supports(opt.dropbearkey, kt):
		pytest.skip(f"{kt} not enabled in this Dropbear build")

	os_kt = kt
	if os_kt == 'dss':
		# OpenSSH calls it 'dsa', Dropbear calls it 'dss'
		os_kt = 'dsa'

	if kt in COMPOSITE_MLDSA_KEYTYPES and not sshkeygen_supports(opt.ssh_keygen, os_kt, tmp_path):
		pytest.skip(f"{opt.ssh_keygen} does not support {os_kt}")

	os_key = tmp_path / 'oskey1'
	db_key = tmp_path / 'dbkey1'

	# Generate an OpenSSH key
	args = [
		opt.ssh_keygen,
		'-f', os_key,
		'-t', os_kt,
		'-N', '', # no password
	]
	if keybits is not None:
		args += ['-b', keybits]
	if keyformat:
		args += ['-m', keyformat]
	p = subprocess.run(args, check=True)

	# Convert to dropbear format
	args = [
		opt.dropbearconvert,
		'openssh', 'dropbear',
		os_key, db_key,
	]
	p = subprocess.run(args, check=True)

	# Compare pubkeys
	args = [
		opt.dropbearkey,
		'-f', db_key,
		'-y'
	]
	p = subprocess.run(args, check=True, stdout=subprocess.PIPE, text=True)
	db_pubkey = p.stdout.splitlines()[1].strip()
	os_pubkey = os_key.with_suffix('.pub').open().read().strip()
	# we compare the whole key including comment since it currently matches
	assert db_pubkey == os_pubkey

@pytest.mark.parametrize("keytype", keytypes)
def test_roundtrip(request, tmp_path, keytype):
	"""
	Dropbear's private key format is deterministic so
	we can compare round trip conversion. (OpenSSH's
	format has more variable comments and other fields).
	"""
	opt = request.config.option
	kt, keybits = parse_keytype(keytype)

	if not dropbearkey_supports(opt.dropbearkey, kt):
		pytest.skip(f"{kt} not enabled in this Dropbear build")

	os_key = tmp_path / 'oskey1'
	db_key1 = tmp_path / 'dbkey1'
	db_key2 = tmp_path / 'dbkey2'

	# generate a key
	args = [
		opt.dropbearkey,
		'-t', kt,
		'-f', db_key1,
	]
	if keybits is not None:
		args += ['-s', keybits]
	p = subprocess.run(args, check=True)

	# convert to openssh
	args = [
		opt.dropbearconvert,
		'dropbear', 'openssh',
		db_key1, os_key,
	]
	p = subprocess.run(args, check=True)

	if kt not in COMPOSITE_MLDSA_KEYTYPES or sshkeygen_supports(opt.ssh_keygen, kt, tmp_path):
		# Check ssh-keygen can read it
		args = [
			opt.ssh_keygen,
			'-f', os_key,
			'-y',
		]
		p = subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE)
		os_pubkey = p.stdout.strip()

		# Compare public keys
		args = [
			opt.dropbearkey,
			'-f', db_key1,
			'-y',
		]
		p = subprocess.run(args, check=True, text=True, stdout=subprocess.PIPE)
		db_pubkey = p.stdout.splitlines()[1].strip()
		# comment may differ
		db_pubkey = db_pubkey.split(' ')[:2]
		os_pubkey = os_pubkey.split(' ')[:2]
		assert db_pubkey == os_pubkey

	# convert back to dropbear
	args = [
		opt.dropbearconvert,
		'openssh', 'dropbear',
		os_key, db_key2,
	]
	p = subprocess.run(args, check=True)
	# check the round trip is identical
	assert db_key1.open('rb').read() == db_key2.open('rb').read()
