import subprocess
import os
import signal
import pty
import tempfile
import logging
import time
import socketserver
import threading
import queue

import pytest

LOCALADDR="127.0.5.5"

@pytest.fixture(scope="module")
def dropbear(request):
	opt = request.config.option
	if opt.remote:
		yield None
		return

	# split so that "dropbearmulti dropbear" works
	args = opt.dropbear.split() + [
		"-p", LOCALADDR + ":" + opt.port, # bind locally only
		"-r", opt.hostkey,
		"-F", "-E",
		]
	print("subprocess args: ", args)

	p = subprocess.Popen(args, stderr=subprocess.PIPE, text=True, start_new_session=True)
	# Wait until it has started listening
	ready = False
	for l in p.stderr:
		print(l.rstrip())
		if "Not backgrounding" in l:
			ready = True
			break
	# Check it's still running
	if not ready or p.poll() is not None:
		try:
			os.killpg(p.pid, signal.SIGTERM)
		except ProcessLookupError:
			pass
		p.stderr.close()
		pytest.fail("dropbear failed to start")

	lines = []
	def drain_stderr():
		for l in p.stderr:
			lines.append(l.rstrip())
	stderr_thread = threading.Thread(target=drain_stderr, daemon=True)
	stderr_thread.start()

	# Ready
	yield p
	try:
		os.killpg(p.pid, signal.SIGTERM)
	except ProcessLookupError:
		pass
	try:
		p.wait(timeout=10)
	except subprocess.TimeoutExpired:
		try:
			os.killpg(p.pid, signal.SIGKILL)
		except ProcessLookupError:
			pass
		p.wait(timeout=5)
	stderr_thread.join(timeout=10)
	if stderr_thread.is_alive():
		try:
			os.killpg(p.pid, signal.SIGKILL)
		except ProcessLookupError:
			pass
		stderr_thread.join(timeout=5)
	p.stderr.close()
	assert not stderr_thread.is_alive()
	print("Terminated dropbear. Flushing output:")
	for l in lines:
		print(l)

	for l in lines:
		# Crude segfault detection to catch segfaults in server
		# child processes.
		assert "Aiee, segfault" not in l

	print("Done")

def dbclient(request, *args, **kwargs):
	opt = request.config.option
	host = opt.remote or LOCALADDR
	# split so that "dropbearmulti dbclient" works
	base_args = opt.dbclient.split() + ["-y", host, "-p", opt.port]
	if opt.user:
		base_args.extend(['-l', opt.user])
	full_args = base_args + list(args)
	print("subprocess args: ", full_args)
	bg = kwargs.get("background")
	if "background" in kwargs:
		del kwargs["background"]
	if bg:
		return subprocess.Popen(full_args, **kwargs)
	else:
		kwargs.setdefault("timeout", 10)
		# wait for response
		return subprocess.run(full_args, **kwargs)

def own_venv_command():
	""" Returns a command to run as a prefix to get the same venv
	as the current running Python. Returns '' on not a virtualenv
	"""
	try:
		venv = os.environ['VIRTUAL_ENV']
	except KeyError:
		return ""

	# note: bash/zsh unix specific
	return f"source {venv}/bin/activate"

class HandleTcp(socketserver.ThreadingMixIn, socketserver.TCPServer):

	# override TCPServer's default, avoids TIME_WAIT
	allow_reuse_address = True
	daemon_threads = True
	block_on_close = False

	""" Listens for a single incoming request, sends a response if given,
	and returns the inbound data.
	Reponse can be a queue object, in which case each item in the queue will
	be sent as a response, until it receives a None item.
	"""
	def __init__(self, port, timeout, response=None):
		super().__init__(('127.0.0.1', port), self.Handler)
		self.port = self.server_address[1]
		self.timeout = timeout
		self.response = response
		self.sink = None
		self.accepted = threading.Event()

	class Handler(socketserver.StreamRequestHandler):
		def handle(self):
			self.server.accepted.set()
			if isinstance(self.server.response, queue.Queue):
				while True:
					i = self.server.response.get()
					if i is None:
						break
					self.wfile.write(i)
			elif self.server.response:
				self.wfile.write(self.server.response)
			assert self.server.sink is None, ">1 request sent to handler"
			self.server.sink = self.rfile.read()

	def __enter__(self):
		self.server_thread = threading.Thread(target=self.serve_forever)
		self.server_thread.daemon = True
		self.server_thread.start()
		return self

	def __exit__(self, *exc_stuff):
		self.shutdown()
		self.server_thread.join()
		self.server_close()

	def inbound(self):
		""" Returns the data sent to the socket """
		return self.sink

def readall_socket(sock):
	b = []
	while True:
		i = sock.recv(4096)
		if not i:
			break
		b.append(i)
	return b''.join(b)

# returns a str
def random_alnum(size):
	r = os.urandom(500 + size*5)
	return bytes(i for i in r if bytes((i,)).isalnum())[:size].decode()


