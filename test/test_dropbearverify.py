"""
Tests dropbearverify with signatures made by ssh-keygen.
dropbearverify isn't built by default, use
  make PROGRAMS="dropbear dbclient dropbearkey dropbearconvert dropbearverify"
"""
import os
import subprocess

import pytest

FIRMWARE = b"This stands in for a firmware image.\n"

KEYTYPES = ["ed25519", "ecdsa-256", "ecdsa-384", "ecdsa-521"]

# Security keys need hardware to sign, so these were made in advance.
# Public key, signature of FIRMWARE, signature without user presence (touch)
SK_SAMPLES = {
	"sk-ed25519": (
		"""sk-ssh-ed25519@openssh.com AAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAILeVNO6K4JGl4YjgwDynecrUW6DQTbUbEjx8/6MbEnH4AAAABHNzaDo=
""",
		"""-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgt5U07o
rgkaXhiODAPKd5ytRboNBNtRsSPHz/oxsScfgAAAAEc3NoOgAAAARmaWxlAAAAAAAAAAZz
aGE1MTIAAABnAAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAQMXwm3584JWbvU
oU5rc5w4aQWWEhT8lMAoZdfqBCxCmHYGV6wYLxsX1nqxKeZ6+ZXiUklzxGny3RSMD9ucsx
UQoBAAAABw==
-----END SSH SIGNATURE-----
""",
		"""-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAEoAAAAac2stc3NoLWVkMjU1MTlAb3BlbnNzaC5jb20AAAAgt5U07o
rgkaXhiODAPKd5ytRboNBNtRsSPHz/oxsScfgAAAAEc3NoOgAAAARmaWxlAAAAAAAAAAZz
aGE1MTIAAABnAAAAGnNrLXNzaC1lZDI1NTE5QG9wZW5zc2guY29tAAAAQC1DP/JKQzX8yd
vLt3wjwA112GmoRqseEGEsrY0ZMnY+uWCXsVXC1cEpPDDBRHKb6tSgNlhlmwnKfHBgYN/+
FQ0AAAAABw==
-----END SSH SIGNATURE-----
""",
	),
	"sk-ecdsa": (
		"""sk-ecdsa-sha2-nistp256@openssh.com AAAAInNrLWVjZHNhLXNoYTItbmlzdHAyNTZAb3BlbnNzaC5jb20AAAAIbmlzdHAyNTYAAABBBFTjeP0x4r3K8hpWfp428iNjtJuRhXCup6Yaha3nAAuEXwFIIuMpLpZQwY8cY+/zssn/iDLAdqjxE77NUMOiMT0AAAAEc3NoOg==
""",
		"""-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAH8AAAAic2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbQ
AAAAhuaXN0cDI1NgAAAEEEVON4/THivcryGlZ+njbyI2O0m5GFcK6nphqFrecAC4RfAUgi
4ykullDBjxxj7/Oyyf+IMsB2qPETvs1Qw6IxPQAAAARzc2g6AAAABGZpbGUAAAAAAAAABn
NoYTUxMgAAAHgAAAAic2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbQAAAEkA
AAAgfbwna847rx3blUMdequWd2Ceg3zrXigIP02bvPEffPcAAAAhALDjSI/wBMuS7mz+I2
01Q9UmVzougti9+eH+8VazhTsJAQAAAAc=
-----END SSH SIGNATURE-----
""",
		"""-----BEGIN SSH SIGNATURE-----
U1NIU0lHAAAAAQAAAH8AAAAic2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbQ
AAAAhuaXN0cDI1NgAAAEEEVON4/THivcryGlZ+njbyI2O0m5GFcK6nphqFrecAC4RfAUgi
4ykullDBjxxj7/Oyyf+IMsB2qPETvs1Qw6IxPQAAAARzc2g6AAAABGZpbGUAAAAAAAAABn
NoYTUxMgAAAHgAAAAic2stZWNkc2Etc2hhMi1uaXN0cDI1NkBvcGVuc3NoLmNvbQAAAEkA
AAAhANM1zVfxEY9C29033uIKIpXlxiAwac6EnEpdti4XGPrbAAAAIB2fapyt8r4OmOfaDT
4wML5gMKiBM06UvCh6AtJhWz7WAAAAAAc=
-----END SSH SIGNATURE-----
""",
	),
}

@pytest.fixture
def verify(request, tmp_path):
	prog = request.config.option.dropbearverify
	if not os.path.exists(prog):
		pytest.skip("dropbearverify isn't built")
	(tmp_path / "fw").write_bytes(FIRMWARE)
	def run(sig, keys, firmware=tmp_path / "fw", namespace="file"):
		r = subprocess.run([prog, "-n", namespace, firmware, sig, keys], capture_output=True, text=True)
		# not a crash
		assert r.returncode in (0, 1)
		assert r.stdout.startswith("OK: ") == (r.returncode == 0)
		return r.returncode == 0
	return run

@pytest.fixture
def sign(request, tmp_path):
	keygen = request.config.option.ssh_keygen
	def run(keytype, namespace="file", opts=()):
		"""Returns signature and public key paths"""
		key = tmp_path / f"key-{keytype}"
		if not key.exists():
			t, _, bits = keytype.partition("-")
			args = [keygen, "-q", "-t", t, "-N", "", "-f", key]
			if bits:
				args += ["-b", bits]
			subprocess.run(args, check=True)
		sig = tmp_path / f"{keytype}.sig"
		with sig.open("wb") as f:
			subprocess.run([keygen, "-Y", "sign", "-n", namespace, "-f", key, *opts],
				input=FIRMWARE, stdout=f, check=True)
		return sig, tmp_path / f"key-{keytype}.pub"
	return run

@pytest.mark.parametrize("hashalg", ["sha256", "sha512"])
@pytest.mark.parametrize("keytype", KEYTYPES)
def test_valid(verify, sign, keytype, hashalg):
	assert verify(*sign(keytype, opts=["-O", f"hashalg={hashalg}"]))

@pytest.mark.parametrize("keytype", KEYTYPES)
def test_modified_file(verify, sign, tmp_path, keytype):
	sig, pub = sign(keytype)
	f = tmp_path / "other"
	for data in (b"", FIRMWARE + b"x", FIRMWARE[:-1]):
		f.write_bytes(data)
		assert not verify(sig, pub, firmware=f)

@pytest.mark.parametrize("keytype", SK_SAMPLES)
def test_security_key(verify, tmp_path, keytype):
	pub, sig, notouch = SK_SAMPLES[keytype]
	(tmp_path / "pub").write_text(pub)
	(tmp_path / "sig").write_text(sig)
	assert verify(tmp_path / "sig", tmp_path / "pub")
	(tmp_path / "sig").write_text(notouch)
	assert not verify(tmp_path / "sig", tmp_path / "pub")

def test_namespace(verify, sign):
	# Signatures made for other purposes aren't accepted
	for namespace in ("git", "file2", "fil"):
		sig, pub = sign("ed25519", namespace=namespace)
		assert not verify(sig, pub)
		assert not verify(sig, pub, namespace="other")
		assert verify(sig, pub, namespace=namespace)
	sig, pub = sign("ed25519")
	assert not verify(sig, pub, namespace="")

def test_rsa_unsupported(verify, sign):
	assert not verify(*sign("rsa"))

def test_malformed_signature(verify, sign, tmp_path):
	sig, pub = sign("ed25519")
	good = sig.read_text()
	lines = good.splitlines()
	f = tmp_path / "bad"
	for bad in (
		"",
		"x" + good,
		lines[0],
		"\n".join(lines[:-1]),
		"\n".join([lines[0], lines[-1]]),
		"\n".join([lines[0], lines[1], lines[-1]]),
		"\n".join([lines[0], *lines[2:]]),
		lines[0] + "\n" + "A" * 20000 + "\n" + lines[-1],
	):
		f.write_text(bad)
		assert not verify(f, pub)

def test_trusted_keys(verify, sign, tmp_path):
	sig, pub = sign("ed25519")
	key = pub.read_text()
	other = sign("ecdsa-384")[1].read_text()
	f = tmp_path / "keys"
	# Comments, blank lines, other keys, bad lines, no newline at the end
	f.write_text(f"# signing keys\n\n{other}ssh-ed25519\nssh-ed25519 !!\n{key.strip()} my key")
	assert verify(sig, f)
	for bad in ("", other, "#" + key, "restrict " + key, "cert-authority " + key):
		f.write_text(bad)
		assert not verify(sig, f)

def test_missing_files(verify, sign, tmp_path):
	sig, pub = sign("ed25519")
	missing = tmp_path / "missing"
	# A directory can be opened but not read
	for bad in (missing, tmp_path):
		assert not verify(bad, pub)
		assert not verify(sig, bad)
		assert not verify(sig, pub, firmware=bad)

@pytest.mark.parametrize("args", [[], ["a", "b"], ["a", "b", "c"], ["a", "b", "c", "d", "e"], ["-n"], ["-n", "file", "a", "b"], ["-x", "a", "b"]])
def test_usage(request, verify, args):
	r = subprocess.run([request.config.option.dropbearverify, *args], capture_output=True)
	assert r.returncode == 2
