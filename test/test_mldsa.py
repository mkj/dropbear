import base64
import os
import pwd
import shutil
import socket
import stat
import struct
import subprocess
import tempfile
import time
from pathlib import Path

import pytest


def _is_dropbear_authdir_safe(path: Path, uid: int, pw_dir: str) -> bool:
	"""Mirror dropbear's checkpubkeyperms() ancestor ownership/permission walk."""
	cur = os.path.normpath(str(path))
	home_norm = os.path.normpath(pw_dir) if pw_dir else ""
	while cur:
		try:
			st = os.stat(cur)
		except OSError:
			return False
		if st.st_uid not in (uid, 0):
			return False
		if st.st_mode & (stat.S_IWGRP | stat.S_IWOTH):
			return False
		if home_norm and cur == home_norm:
			return True
		parent = os.path.dirname(cur)
		if not parent or parent == cur:
			return True
		cur = parent
	return False


@pytest.fixture
def secure_authdir(tmp_path):
	"""Provide an authorized_keys dir whose ancestors pass checkpubkeyperms()."""
	uid = os.getuid()
	pw_dir = pwd.getpwuid(uid).pw_dir
	if _is_dropbear_authdir_safe(tmp_path, uid, pw_dir):
		authdir = tmp_path / "auth"
		authdir.mkdir(mode=0o700)
		authdir.chmod(0o700)
		yield authdir
		return

	for base in (Path(pw_dir), Path.cwd()):
		if base.is_dir() and os.access(base, os.W_OK) and _is_dropbear_authdir_safe(base, uid, pw_dir):
			with tempfile.TemporaryDirectory(prefix=".dropbear-test-auth-", dir=str(base)) as d:
				authdir = Path(d)
				authdir.chmod(0o700)
				yield authdir
			return

	pytest.skip("No ancestor directory satisfies Dropbear authorized_keys permission checks")


def _free_port() -> int:
	with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as s:
		s.bind(("127.0.0.1", 0))
		return s.getsockname()[1]


def _wait_tcp(port: int, timeout: float = 5.0) -> None:
	deadline = time.monotonic() + timeout
	while time.monotonic() < deadline:
		try:
			with socket.create_connection(("127.0.0.1", port), timeout=0.2):
				return
		except OSError:
			time.sleep(0.05)
	raise RuntimeError(f"port {port} did not open within {timeout}s")


def _dropbearkey_supports(dropbearkey: str, keytype: str) -> bool:
	p = subprocess.run(
		[dropbearkey, "-h"],
		stdout=subprocess.PIPE,
		stderr=subprocess.PIPE,
		text=True,
	)
	return keytype in (p.stdout + p.stderr)


def _find_openssh_tools(ssh_keygen_opt: str):
	kg = shutil.which(ssh_keygen_opt) or ssh_keygen_opt
	kg_path = Path(kg).resolve()
	bindir = kg_path.parent
	prefix = bindir.parent

	def pick(name: str, extra_dirs=()):
		for d in [bindir, *extra_dirs]:
			cand = d / name
			if cand.exists() and os.access(cand, os.X_OK):
				return str(cand)
		return shutil.which(name)

	return {
		"ssh_keygen": str(kg_path),
		"ssh": pick("ssh"),
		"sshd": pick("sshd", (prefix / "sbin", Path("/opt/homebrew/sbin"), Path("/usr/sbin"))),
		"ssh_agent": pick("ssh-agent"),
		"ssh_add": pick("ssh-add"),
	}


def _openssh_supports_mldsa44(ssh_keygen: str, tmp_path: Path) -> bool:
	probe = tmp_path / "probe_mldsa44"
	p = subprocess.run(
		[ssh_keygen, "-t", "mldsa44-ed25519", "-N", "", "-f", str(probe), "-q"],
		stdout=subprocess.PIPE,
		stderr=subprocess.PIPE,
		text=True,
	)
	for suf in ("", ".pub"):
		f = tmp_path / f"probe_mldsa44{suf}"
		if f.exists():
			f.unlink()
	return p.returncode == 0


def test_algolist_help(request):
	opt = request.config.option
	for flag, needle in (("-c", "Available ciphers:"), ("-m", "Available MACs:")):
		p = subprocess.run(
			[opt.dbclient, flag, "help"],
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
		)
		out = p.stdout + p.stderr
		assert needle in out
		line = out.split(needle, 1)[1].splitlines()[0].strip()
		assert len(line) > 0


def test_dropbear_help_hostkey_paths(request):
	opt = request.config.option
	p = subprocess.run(
		[opt.dropbear, "-h"],
		stdout=subprocess.PIPE,
		stderr=subprocess.PIPE,
		text=True,
	)
	out = p.stdout + p.stderr
	if _dropbearkey_supports(opt.dropbearkey, "mldsa44-ed25519"):
		assert "mldsa44-ed25519" in out
	else:
		assert "mldsa44-ed25519" not in out
	if _dropbearkey_supports(opt.dropbearkey, "mldsa87-p384"):
		assert "mldsa87-p384" in out
	else:
		assert "mldsa87-p384" not in out


def test_dropbearkey_default_matrix(request, tmp_path):
	opt = request.config.option
	k44 = tmp_path / "k44"
	if _dropbearkey_supports(opt.dropbearkey, "mldsa44-ed25519"):
		subprocess.run([opt.dropbearkey, "-t", "mldsa44-ed25519", "-f", str(k44)], check=True)
		y44 = subprocess.run(
			[opt.dropbearkey, "-y", "-f", str(k44)],
			check=True,
			stdout=subprocess.PIPE,
			text=True,
		)
		assert any(line.startswith("ssh-mldsa44-ed25519 ") for line in y44.stdout.splitlines())
	else:
		bad44 = subprocess.run(
			[opt.dropbearkey, "-t", "mldsa44-ed25519", "-f", str(k44)],
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
		)
		assert bad44.returncode != 0
		assert not k44.exists()

	if not _dropbearkey_supports(opt.dropbearkey, "mldsa87-p384"):
		k87 = tmp_path / "k87"
		bad = subprocess.run(
			[opt.dropbearkey, "-t", "mldsa87-p384", "-f", str(k87)],
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
		)
		assert bad.returncode != 0
		assert not k87.exists()


@pytest.mark.parametrize(
	"keytype,ssh_name",
	[
		("mldsa44-ed25519", "ssh-mldsa44-ed25519"),
		("mldsa87-p384", "ssh-mldsa87-p384"),
	],
)
def test_dropbear_mldsa_e2e(request, tmp_path, secure_authdir, keytype, ssh_name):
	opt = request.config.option
	if not _dropbearkey_supports(opt.dropbearkey, keytype):
		pytest.skip(f"{keytype} not enabled in this Dropbear build")

	authdir = secure_authdir
	home = tmp_path / "home"
	home.mkdir(mode=0o700)
	(home / ".ssh").mkdir(mode=0o700)

	hostkey = tmp_path / "host.db"
	userkey1 = tmp_path / "user1.db"
	userkey2 = tmp_path / "user2.db"
	ossh_tmp = tmp_path / "host.ossh"
	rt_tmp = tmp_path / "host.rt"

	subprocess.run([opt.dropbearkey, "-t", keytype, "-f", str(hostkey)], check=True)
	subprocess.run([opt.dropbearkey, "-t", keytype, "-f", str(userkey1)], check=True)
	subprocess.run([opt.dropbearkey, "-t", keytype, "-f", str(userkey2)], check=True)

	# Verify Dropbear -> OpenSSH -> Dropbear conversion roundtrip
	subprocess.run([opt.dropbearconvert, "dropbear", "openssh", str(hostkey), str(ossh_tmp)], check=True)
	subprocess.run([opt.dropbearconvert, "openssh", "dropbear", str(ossh_tmp), str(rt_tmp)], check=True)
	assert hostkey.read_bytes() == rt_tmp.read_bytes()

	pub_out = subprocess.run(
		[opt.dropbearkey, "-y", "-f", str(userkey1)],
		check=True,
		stdout=subprocess.PIPE,
		text=True,
	).stdout
	pub1 = next(line.strip() for line in pub_out.splitlines() if line.startswith(ssh_name + " "))

	# Force a long authorized_keys line (> 3400 bytes) to exercise DROPBEAR_MAX_LINE_LENGTH
	pad_cmd = "X" * 512
	pad_comment = "C" * 1024
	authfile = authdir / "authorized_keys"
	authline = f'no-port-forwarding,command="echo MLDSA_E2E_OK_{pad_cmd}" {pub1} {pad_comment}\n'
	assert len(authline) > 3400
	authfile.write_text(authline)
	authfile.chmod(0o600)

	# Reject duplicate hostkey of same algorithm when specified twice with -r
	dup_srv = subprocess.run(
		[opt.dropbear, "-F", "-E", "-s", "-p", f"127.0.0.1:{_free_port()}",
		 "-r", str(hostkey), "-r", str(hostkey)],
		stdout=subprocess.PIPE,
		stderr=subprocess.PIPE,
		text=True,
	)
	assert dup_srv.returncode != 0

	port = _free_port()
	srv = subprocess.Popen(
		[
			opt.dropbear, "-F", "-E", "-s",
			"-p", f"127.0.0.1:{port}",
			"-r", str(hostkey),
			"-D", str(authdir),
		],
		stdout=subprocess.PIPE,
		stderr=subprocess.PIPE,
		text=True,
	)
	env = os.environ.copy()
	env["HOME"] = str(home)
	try:
		_wait_tcp(port)

		# 1. TOFU (-y) + pubkey auth
		r1 = subprocess.run(
			[opt.dbclient, "-y", "-p", str(port), "-i", str(userkey1), "127.0.0.1", "ignored"],
			env=env,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
			check=True,
		)
		assert "MLDSA_E2E_OK" in r1.stdout

		# 2. Strict known_hosts (no -y)
		r2 = subprocess.run(
			[opt.dbclient, "-p", str(port), "-i", str(userkey1), "127.0.0.1", "ignored"],
			env=env,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
			check=True,
		)
		assert "MLDSA_E2E_OK" in r2.stdout

		# 3. Wrong user key must be rejected cleanly
		bad_user = subprocess.run(
			[opt.dbclient, "-p", str(port), "-i", str(userkey2), "127.0.0.1", "ignored"],
			env=env,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
		)
		assert bad_user.returncode != 0
		assert "MLDSA_E2E_OK" not in bad_user.stdout

		# 4. Corrupted known_hosts entry must reject hostkey
		kh = home / ".ssh" / "known_hosts"
		kh_parts = kh.read_text().strip().split()
		raw_hk = bytearray(base64.b64decode(kh_parts[2]))
		raw_hk[-1] ^= 0x01
		kh.write_text(f"{kh_parts[0]} {kh_parts[1]} {base64.b64encode(bytes(raw_hk)).decode()}\n")

		bad_host = subprocess.run(
			[opt.dbclient, "-p", str(port), "-i", str(userkey1), "127.0.0.1", "ignored"],
			env=env,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
		)
		assert bad_host.returncode != 0
	finally:
		srv.terminate()
		srv.wait(timeout=5)


def test_openssh_mldsa44_interop(request, tmp_path, secure_authdir):
	opt = request.config.option
	if not _dropbearkey_supports(opt.dropbearkey, "mldsa44-ed25519"):
		pytest.skip("mldsa44-ed25519 not enabled in this Dropbear build")
	tools = _find_openssh_tools(opt.ssh_keygen)
	if not _openssh_supports_mldsa44(tools["ssh_keygen"], tmp_path):
		pytest.skip(f"{tools['ssh_keygen']} does not support mldsa44-ed25519")
	if not tools["ssh"] or not tools["sshd"] or not tools["ssh_agent"] or not tools["ssh_add"]:
		pytest.skip("OpenSSH client/server/agent binaries not found")

	authdir = secure_authdir
	db_home = tmp_path / "db_home"
	db_home.mkdir(mode=0o700)
	(db_home / ".ssh").mkdir(mode=0o700)
	ag_home = tmp_path / "ag_home"
	ag_home.mkdir(mode=0o700)
	(ag_home / ".ssh").mkdir(mode=0o700)

	ossh_host = tmp_path / "ossh_host"
	ossh_user = tmp_path / "ossh_user"
	db_host = tmp_path / "db_host"
	db_user = tmp_path / "db_user"

	subprocess.run([tools["ssh_keygen"], "-t", "mldsa44-ed25519", "-N", "", "-f", str(ossh_host), "-q"], check=True)
	subprocess.run([tools["ssh_keygen"], "-t", "mldsa44-ed25519", "-N", "", "-f", str(ossh_user), "-q"], check=True)
	subprocess.run([opt.dropbearkey, "-t", "mldsa44-ed25519", "-f", str(db_host)], check=True)
	subprocess.run([opt.dropbearkey, "-t", "mldsa44-ed25519", "-f", str(db_user)], check=True)

	ossh_host_db = tmp_path / "ossh_host.db"
	ossh_user_db = tmp_path / "ossh_user.db"
	db_host_ossh = tmp_path / "db_host.ossh"
	db_user_ossh = tmp_path / "db_user.ossh"

	subprocess.run([opt.dropbearconvert, "openssh", "dropbear", str(ossh_host), str(ossh_host_db)], check=True)
	subprocess.run([opt.dropbearconvert, "openssh", "dropbear", str(ossh_user), str(ossh_user_db)], check=True)
	subprocess.run([opt.dropbearconvert, "dropbear", "openssh", str(db_host), str(db_host_ossh)], check=True)
	subprocess.run([opt.dropbearconvert, "dropbear", "openssh", str(db_user), str(db_user_ossh)], check=True)
	db_host_ossh.chmod(0o600)
	db_user_ossh.chmod(0o600)

	ossh_user_pub = ossh_user.with_suffix(".pub").read_text().strip()
	db_user_pub_out = subprocess.run(
		[opt.dropbearkey, "-y", "-f", str(db_user)],
		check=True,
		stdout=subprocess.PIPE,
		text=True,
	).stdout
	db_user_pub = next(l.strip() for l in db_user_pub_out.splitlines() if l.startswith("ssh-mldsa44-ed25519 "))

	# A) OpenSSH ssh -> Dropbear server (using OpenSSH-converted hostkey + both user keys)
	authfile = authdir / "authorized_keys"
	authfile.write_text(
		f'command="echo OSSH_TO_DB_OK" {ossh_user_pub}\n'
		f'command="echo OSSH_TO_DB_USER2_OK" {db_user_pub}\n'
	)
	authfile.chmod(0o600)

	port_db = _free_port()
	ossh_kh = tmp_path / "ossh_known_hosts"
	ossh_kh.write_text(f"[127.0.0.1]:{port_db} {ossh_host.with_suffix('.pub').read_text().strip()}\n")

	db_srv = subprocess.Popen(
		[
			opt.dropbear, "-F", "-E", "-s",
			"-p", f"127.0.0.1:{port_db}",
			"-r", str(ossh_host_db),
			"-D", str(authdir),
		],
		stdout=subprocess.PIPE,
		stderr=subprocess.PIPE,
		text=True,
	)
	try:
		_wait_tcp(port_db)
		for ident, expect in ((ossh_user, "OSSH_TO_DB_OK"), (db_user_ossh, "OSSH_TO_DB_USER2_OK")):
			r = subprocess.run(
				[
					tools["ssh"], "-F", "none",
					"-o", "BatchMode=yes",
					"-o", "StrictHostKeyChecking=yes",
					"-o", f"UserKnownHostsFile={ossh_kh}",
					"-o", "HostKeyAlgorithms=ssh-mldsa44-ed25519",
					"-o", "PubkeyAcceptedAlgorithms=ssh-mldsa44-ed25519",
					"-o", "IdentitiesOnly=yes",
					"-i", str(ident), "-p", str(port_db), "127.0.0.1", "ignored",
				],
				stdout=subprocess.PIPE,
				stderr=subprocess.PIPE,
				text=True,
				check=True,
			)
			assert expect in r.stdout

		# ssh-agent + dbclient -> Dropbear server
		sock_dir = Path(tempfile.mkdtemp(prefix="dbag_"))
		sock = sock_dir / "a.s"
		ag = subprocess.Popen(
			[tools["ssh_agent"], "-D", "-a", str(sock)],
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
		)
		try:
			deadline = time.monotonic() + 5.0
			while not sock.exists() and time.monotonic() < deadline:
				time.sleep(0.05)
			assert sock.exists()
			ag_env = os.environ.copy()
			ag_env["SSH_AUTH_SOCK"] = str(sock)
			ag_env["HOME"] = str(ag_home)
			subprocess.run([tools["ssh_add"], str(ossh_user)], env=ag_env, check=True)
			r_ag = subprocess.run(
				[opt.dbclient, "-y", "-p", str(port_db), "127.0.0.1", "ignored"],
				env=ag_env,
				stdout=subprocess.PIPE,
				stderr=subprocess.PIPE,
				text=True,
				check=True,
			)
			assert "OSSH_TO_DB_OK" in r_ag.stdout
		finally:
			ag.terminate()
			ag.wait(timeout=5)
			shutil.rmtree(sock_dir, ignore_errors=True)
	finally:
		db_srv.terminate()
		db_srv.wait(timeout=5)

	# B) dbclient -> OpenSSH sshd
	port_ossh = _free_port()
	sshd_auth = tmp_path / "sshd_authorized_keys"
	sshd_auth.write_text(
		f'command="echo DB_TO_OSSH_OK" {db_user_pub}\n'
		f'command="echo DB_TO_OSSH_USER2_OK" {ossh_user_pub}\n'
	)
	sshd_auth.chmod(0o600)
	username = os.environ.get("USER") or subprocess.check_output(["id", "-un"], text=True).strip()
	sshd_cfg = tmp_path / "sshd_config"
	sshd_cfg.write_text(
		f"ListenAddress 127.0.0.1:{port_ossh}\n"
		f"HostKey {db_host_ossh}\n"
		f"HostKeyAlgorithms ssh-mldsa44-ed25519\n"
		f"PubkeyAcceptedAlgorithms ssh-mldsa44-ed25519\n"
		f"AuthorizedKeysFile {sshd_auth}\n"
		f"StrictModes no\n"
		f"PasswordAuthentication no\n"
		f"KbdInteractiveAuthentication no\n"
		f"UsePAM no\n"
		f"AllowUsers {username}\n"
		f"PidFile {tmp_path / 'sshd.pid'}\n"
	)
	ossh_srv = subprocess.Popen(
		[tools["sshd"], "-D", "-e", "-f", str(sshd_cfg)],
		stdout=subprocess.PIPE,
		stderr=subprocess.PIPE,
		text=True,
	)
	try:
		_wait_tcp(port_ossh)
		db_env = os.environ.copy()
		db_env["HOME"] = str(db_home)
		r1 = subprocess.run(
			[opt.dbclient, "-y", "-p", str(port_ossh), "-i", str(db_user), "127.0.0.1", "ignored"],
			env=db_env,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
			check=True,
		)
		assert "DB_TO_OSSH_OK" in r1.stdout
		r2 = subprocess.run(
			[opt.dbclient, "-p", str(port_ossh), "-i", str(ossh_user_db), "127.0.0.1", "ignored"],
			env=db_env,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
			check=True,
		)
		assert "DB_TO_OSSH_USER2_OK" in r2.stdout
	finally:
		ossh_srv.terminate()
		ossh_srv.wait(timeout=5)


def test_dropbear_query_sigalgs(request):
	opt = request.config.option
	svr = subprocess.run([opt.dropbear, "-Q", "sig"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
	cli = subprocess.run([opt.dbclient, "-Q", "sig"], stdout=subprocess.PIPE, stderr=subprocess.PIPE, text=True, check=True)
	svr_lines = svr.stdout.splitlines()
	cli_lines = cli.stdout.splitlines()
	assert svr_lines == cli_lines
	has44 = _dropbearkey_supports(opt.dropbearkey, "mldsa44-ed25519")
	has87 = _dropbearkey_supports(opt.dropbearkey, "mldsa87-p384")
	if has44:
		assert "ssh-mldsa44-ed25519" in svr_lines
	else:
		assert "ssh-mldsa44-ed25519" not in svr_lines
	if has87:
		assert "ssh-mldsa87-p384" in svr_lines
	else:
		assert "ssh-mldsa87-p384" not in svr_lines
	if has44 and has87:
		assert svr_lines.index("ssh-mldsa87-p384") < svr_lines.index("ssh-mldsa44-ed25519")


@pytest.mark.parametrize(
	"keytype,ssh_name,bad_bits",
	[
		("mldsa44-ed25519", "ssh-mldsa44-ed25519", "256"),
		("mldsa87-p384", "ssh-mldsa87-p384", "384"),
	],
)
def test_dropbearkey_rejects_size_and_accepts_ssh_alias(request, tmp_path, keytype, ssh_name, bad_bits):
	opt = request.config.option
	if not _dropbearkey_supports(opt.dropbearkey, keytype):
		pytest.skip(f"{keytype} not enabled in this Dropbear build")

	sized = tmp_path / "sized"
	bad = subprocess.run(
		[opt.dropbearkey, "-t", keytype, "-s", bad_bits, "-f", str(sized)],
		stdout=subprocess.PIPE,
		stderr=subprocess.PIPE,
		text=True,
	)
	assert bad.returncode != 0
	assert "Omit -s" in bad.stderr
	assert not sized.exists()

	alias_key = tmp_path / "alias_key"
	subprocess.run([opt.dropbearkey, "-t", ssh_name, "-f", str(alias_key)], check=True)
	y_out = subprocess.run(
		[opt.dropbearkey, "-y", "-f", str(alias_key)],
		check=True,
		stdout=subprocess.PIPE,
		text=True,
	).stdout
	assert any(line.startswith(ssh_name + " ") for line in y_out.splitlines())


def _openssh_parse_offsets(ossh_path: Path):
	header, *encoded, footer = ossh_path.read_bytes().splitlines()
	assert header == b"-----BEGIN OPENSSH PRIVATE KEY-----"
	assert footer == b"-----END OPENSSH PRIVATE KEY-----"
	blob = bytearray(base64.b64decode(b"".join(encoded)))
	magic = b"openssh-key-v1\0"
	assert blob.startswith(magic)
	pos = len(magic)
	for _ in range(3):
		pos += 4 + struct.unpack_from(">I", blob, pos)[0]
	pos += 4
	pub_len = struct.unpack_from(">I", blob, pos)[0]
	priv_pos = pos + 4 + pub_len
	return blob, pos, priv_pos


def _openssh_rewrite(dest: Path, blob: bytearray) -> None:
	b64 = base64.b64encode(bytes(blob)).decode("ascii")
	lines = [b64[i:i + 64] for i in range(0, len(b64), 64)]
	dest.write_text(
		"-----BEGIN OPENSSH PRIVATE KEY-----\n"
		+ "\n".join(lines)
		+ "\n-----END OPENSSH PRIVATE KEY-----\n"
	)
	dest.chmod(0o600)


@pytest.mark.parametrize(
	"field",
	[
		"public",
		"short-public-len",
		"truncated-public-hdr",
		"public-trailing",
		"truncated-private-hdr",
		"private-length",
		"short-checkints",
		"checkint",
	],
)
def test_mldsa_convert_rejects_corruption(request, tmp_path, field):
	opt = request.config.option
	if not _dropbearkey_supports(opt.dropbearkey, "mldsa44-ed25519"):
		pytest.skip("mldsa44-ed25519 not enabled in this Dropbear build")
	native = tmp_path / "key.db"
	converted = tmp_path / "key.openssh"
	subprocess.run([opt.dropbearkey, "-t", "mldsa44-ed25519", "-f", str(native)], check=True)
	subprocess.run([opt.dropbearconvert, "dropbear", "openssh", str(native), str(converted)], check=True)

	blob, public, private = _openssh_parse_offsets(converted)
	if field == "public":
		blob[public + 4 + 4 + len("ssh-mldsa44-ed25519") + 4] ^= 0x01
	elif field == "short-public-len":
		struct.pack_into(">I", blob, public, 0)
	elif field == "truncated-public-hdr":
		del blob[public + 3:]
	elif field == "public-trailing":
		struct.pack_into(">I", blob, public, private - public - 4 + 1)
	elif field == "truncated-private-hdr":
		del blob[private + 3:]
	elif field == "private-length":
		blob[private + 3] ^= 0x01
	elif field == "short-checkints":
		struct.pack_into(">I", blob, private, 4)
		del blob[private + 8:]
	elif field == "checkint":
		blob[private + 4] ^= 0x01

	corrupt = tmp_path / f"corrupt_{field}.openssh"
	out_db = tmp_path / f"out_{field}.db"
	_openssh_rewrite(corrupt, blob)
	res = subprocess.run(
		[opt.dropbearconvert, "openssh", "dropbear", str(corrupt), str(out_db)],
		stdout=subprocess.PIPE,
		stderr=subprocess.PIPE,
		text=True,
	)
	assert res.returncode != 0
	assert not out_db.exists()


def test_mldsa87_all_hostkeys_coexist(request, tmp_path, secure_authdir):
	opt = request.config.option
	if not _dropbearkey_supports(opt.dropbearkey, "mldsa87-p384"):
		pytest.skip("mldsa87-p384 not enabled in this Dropbear build")

	sig_out = subprocess.run(
		[opt.dropbear, "-Q", "sig"],
		stdout=subprocess.PIPE,
		stderr=subprocess.PIPE,
		text=True,
		check=True,
	).stdout.splitlines()

	host_Specs = [
		("mldsa87-p384", ()),
	]
	if "ssh-mldsa44-ed25519" in sig_out:
		host_Specs.append(("mldsa44-ed25519", ()))
	if "ssh-ed25519" in sig_out:
		host_Specs.append(("ed25519", ()))
	if "ecdsa-sha2-nistp256" in sig_out:
		host_Specs.append(("ecdsa", ("-s", "256")))
	if "ecdsa-sha2-nistp384" in sig_out:
		host_Specs.append(("ecdsa", ("-s", "384")))
	if "ecdsa-sha2-nistp521" in sig_out:
		host_Specs.append(("ecdsa", ("-s", "521")))
	if "rsa-sha2-256" in sig_out or "ssh-rsa" in sig_out:
		host_Specs.append(("rsa", ("-s", "1024")))

	host_args = []
	composite87_pub = None
	p384_pub = None
	for idx, (kt, extra) in enumerate(host_Specs):
		hk = tmp_path / f"host_{idx}"
		subprocess.run([opt.dropbearkey, "-t", kt, *extra, "-f", str(hk)], check=True)
		pub = next(
			l.strip()
			for l in subprocess.run([opt.dropbearkey, "-y", "-f", str(hk)], check=True, stdout=subprocess.PIPE, text=True).stdout.splitlines()
			if l.startswith("ssh-") or l.startswith("ecdsa-")
		)
		if kt == "mldsa87-p384":
			composite87_pub = " ".join(pub.split()[:2])
		if kt == "ecdsa" and extra == ("-s", "384"):
			p384_pub = " ".join(pub.split()[:2])
		host_args.extend(["-r", str(hk)])

	assert composite87_pub is not None
	user_db = tmp_path / "user87"
	subprocess.run([opt.dropbearkey, "-t", "mldsa87-p384", "-f", str(user_db)], check=True)
	user_pub = next(l.strip() for l in subprocess.run([opt.dropbearkey, "-y", "-f", str(user_db)], check=True, stdout=subprocess.PIPE, text=True).stdout.splitlines() if l.startswith("ssh-mldsa87-p384 "))

	authdir = secure_authdir
	authfile = authdir / "authorized_keys"
	authlines = [f'command="echo COEXIST_87_OK" {user_pub}']

	ossh_user = tmp_path / "user_p384"
	ossh_user_db = tmp_path / "user_p384.db"
	tools = _find_openssh_tools(opt.ssh_keygen)
	if p384_pub and tools["ssh"]:
		subprocess.run([opt.dropbearkey, "-t", "ecdsa", "-s", "384", "-f", str(ossh_user_db)], check=True)
		subprocess.run([opt.dropbearconvert, "dropbear", "openssh", str(ossh_user_db), str(ossh_user)], check=True)
		ossh_user.chmod(0o600)
		p384_user_pub = next(l.strip() for l in subprocess.run([opt.dropbearkey, "-y", "-f", str(ossh_user_db)], check=True, stdout=subprocess.PIPE, text=True).stdout.splitlines() if l.startswith("ecdsa-sha2-nistp384 "))
		authlines.append(f'command="echo COEXIST_P384_OK" {p384_user_pub}')

	authfile.write_text("\n".join(authlines) + "\n")
	authfile.chmod(0o600)

	home = tmp_path / "home"
	home.mkdir(mode=0o700)
	(home / ".ssh").mkdir(mode=0o700)
	(home / ".ssh" / "known_hosts").write_text(f"127.0.0.1 {composite87_pub}\n")

	port = _free_port()
	srv = subprocess.Popen(
		[opt.dropbear, "-F", "-E", "-s", "-p", f"127.0.0.1:{port}", "-D", str(authdir), *host_args],
		stdout=subprocess.PIPE,
		stderr=subprocess.PIPE,
		text=True,
	)
	try:
		_wait_tcp(port)
		env = os.environ.copy()
		env["HOME"] = str(home)
		r_db = subprocess.run(
			[opt.dbclient, "-p", str(port), "-i", str(user_db), "127.0.0.1", "ignored"],
			env=env,
			stdout=subprocess.PIPE,
			stderr=subprocess.PIPE,
			text=True,
			check=True,
		)
		assert "COEXIST_87_OK" in r_db.stdout

		if p384_pub and tools["ssh"]:
			ossh_kh = tmp_path / "ossh_kh"
			ossh_kh.write_text(f"[127.0.0.1]:{port} {p384_pub}\n")
			r_ssh = subprocess.run(
				[
					tools["ssh"], "-F", "none",
					"-o", "BatchMode=yes",
					"-o", "StrictHostKeyChecking=yes",
					"-o", f"UserKnownHostsFile={ossh_kh}",
					"-o", "HostKeyAlgorithms=ecdsa-sha2-nistp384",
					"-o", "PubkeyAcceptedAlgorithms=ecdsa-sha2-nistp384",
					"-o", "IdentitiesOnly=yes",
					"-i", str(ossh_user), "-p", str(port), "127.0.0.1", "ignored",
				],
				stdout=subprocess.PIPE,
				stderr=subprocess.PIPE,
				text=True,
				check=True,
			)
			assert "COEXIST_P384_OK" in r_ssh.stdout
	finally:
		srv.terminate()
		srv.wait(timeout=5)
