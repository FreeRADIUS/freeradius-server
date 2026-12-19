#!/usr/bin/env python3
"""Run one scenario of the RADIUS/1.1 (RFC 9765) negotiation tests.

The script:

1. Writes a self-signed certificate to the output directory.
2. Starts radiusd with two TLS listeners.  One listener has
   `radiusv1_1 = require`, and the other listener has
   `radiusv1_1 = allow`.
3. Runs the scenario.
4. Stops radiusd.

The exit status is non-zero when the scenario fails.

OpenSSL keeps one Application-Layer Protocol Negotiation (ALPN) callback
per SSL_CTX, and every connection to a listener shares the SSL_CTX of the
listener.  The scenarios check that the server records the result of ALPN
negotiation on the connection which negotiated the result.

The script waits for a line in the output of radiusd, or for a socket
timeout.  The script does not call `time.sleep()`.
"""
import argparse
import os
import re
import shlex
import signal
import socket
import ssl
import struct
import subprocess
import sys
import threading

READY = "Ready to process requests"
ALPN = "radius/1.1"
TIMEOUT = 5

PW_ACCESS_REQUEST = 1
PW_ACCESS_ACCEPT = 2
PW_USER_NAME = 1
PW_USER_PASSWORD = 2


class TestFailure(Exception):
    """The scenario did not behave as expected."""


class Radiusd:
    """A radiusd process, and the lines that the process writes."""

    def __init__(self, command: str, dictdir: str, conf_dir: str,
                 env: dict[str, str], log_path: str):
        self.log_path = log_path

        words = shlex.split(command)
        self._env = dict(os.environ, **env)
        while words and '=' in words[0]:
            name, value = words.pop(0).split('=', 1)
            self._env[name] = value

        # Because TLS listeners need threads, the script runs radiusd with
        # `-fxx` instead of `-X`.
        self._args = words + ['-fxx', '-l', 'stdout', '-d', conf_dir,
                              '-D', dictdir]

        self._proc: subprocess.Popen = None
        self._reader: threading.Thread = None
        self._lines: list[str] = []
        self._cond = threading.Condition()

    def start(self, timeout: float) -> None:
        """Start radiusd and wait until radiusd writes READY.

        Raise TestFailure when radiusd does not write READY before the
        timeout expires.
        """
        self._proc = subprocess.Popen(self._args, env=self._env,
                                      stdout=subprocess.PIPE,
                                      stderr=subprocess.STDOUT, text=True,
                                      errors='replace',
                                      start_new_session=True)
        self._reader = threading.Thread(target=self._read, daemon=True)
        self._reader.start()

        if not self.wait_for(re.escape(READY), timeout):
            raise TestFailure("radiusd did not become ready")

    def alive(self) -> bool:
        return self._proc.poll() is None

    def count(self, pattern: str) -> int:
        regex = re.compile(pattern)
        with self._cond:
            return sum(1 for line in self._lines if regex.search(line))

    def wait_for(self, pattern: str, timeout: float, count: int = 1) -> bool:
        """Wait until `count` lines match the regular expression `pattern`.

        Return True when `count` lines match.  Return False when the timeout
        expires, or when radiusd exits before `count` lines match.
        """
        regex = re.compile(pattern)

        def matches() -> int:
            return sum(1 for line in self._lines if regex.search(line))

        with self._cond:
            self._cond.wait_for(lambda: matches() >= count
                                or self._proc.poll() is not None, timeout)
            return matches() >= count

    def tail(self, count: int = 40) -> str:
        with self._cond:
            return ''.join(self._lines[-count:])

    def stop(self) -> None:
        """Stop radiusd and all of the processes that radiusd started."""
        if self._proc is None:
            return

        if self.alive():
            os.killpg(self._proc.pid, signal.SIGTERM)

        try:
            self._proc.wait(10)
        except subprocess.TimeoutExpired:
            os.killpg(self._proc.pid, signal.SIGKILL)
            self._proc.wait()

        # The reader thread closes the log file when radiusd closes stdout.
        self._reader.join(10)

    def _read(self) -> None:
        with open(self.log_path, 'w', encoding='utf-8') as log:
            for line in self._proc.stdout:
                log.write(line)
                with self._cond:
                    self._lines.append(line)
                    self._cond.notify_all()

        with self._cond:
            self._cond.notify_all()


def require(condition: bool, message: str) -> None:
    if not condition:
        raise TestFailure(message)


def free_tcp_port() -> int:
    """Return a TCP port on 127.0.0.1 which no process used when checked."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def make_certificate(out_dir: str) -> None:
    """Write `server.pem` and `server.key` to `out_dir`."""
    result = subprocess.run(
        ['openssl', 'req', '-x509', '-newkey', 'rsa:2048', '-nodes',
         '-days', '30', '-subj', '/CN=radiusv11 test',
         '-keyout', os.path.join(out_dir, 'server.key'),
         '-out', os.path.join(out_dir, 'server.pem')],
        capture_output=True, text=True, check=False)
    if result.returncode != 0:
        raise TestFailure("openssl could not make the certificate:\n"
                          + result.stderr)


def tls_context(alpn: bool) -> ssl.SSLContext:
    """Return a TLS 1.3 client context.

    When `alpn` is True, the context offers `radius/1.1` in ALPN.  When
    `alpn` is False, the context does not send ALPN.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = ssl.TLSVersion.TLSv1_3
    ctx.maximum_version = ssl.TLSVersion.TLSv1_3
    if alpn:
        ctx.set_alpn_protocols([ALPN])
    return ctx


def connect(port: int) -> socket.socket:
    """Open a TCP connection, and do not start TLS."""
    sock = socket.create_connection(('127.0.0.1', port), TIMEOUT)
    sock.settimeout(TIMEOUT)
    return sock


def handshake(sock: socket.socket, alpn: bool) -> ssl.SSLSocket:
    """Run the TLS handshake on a connection from connect()."""
    return tls_context(alpn).wrap_socket(sock)


def access_request(token: int) -> bytes:
    """Return a RADIUS/1.1 Access-Request.

    RFC 9765 replaces the Identifier with a reserved octet, and the
    Request Authenticator with a 4-octet Token and 12 reserved octets.
    access_request() does not obfuscate User-Password.
    """
    attrs = b''
    for attr, value in ((PW_USER_NAME, b'bob'), (PW_USER_PASSWORD, b'hello')):
        attrs += struct.pack('!BB', attr, len(value) + 2) + value

    header = struct.pack('!BBHI12x', PW_ACCESS_REQUEST, 0, 20 + len(attrs),
                         token)
    return header + attrs


def read_packet(sock: ssl.SSLSocket) -> bytes:
    """Return one RADIUS packet.

    Return b'' when the server closes the connection, or when the TLS layer
    raises an error.
    """
    data = b''
    while len(data) < 4 or len(data) < struct.unpack('!H', data[2:4])[0]:
        try:
            chunk = sock.recv(4096)
        except (ConnectionError, ssl.SSLError):
            return b''
        if not chunk:
            return b''
        data += chunk
    return data


def check_radiusv11_reply(sock: ssl.SSLSocket, token: int) -> None:
    """Send a RADIUS/1.1 request, and check that the reply is RADIUS/1.1.

    A RADIUS/1.1 reply copies the Token of the request into octets 4-7, and
    has 12 zero octets after the Token.  A RADIUS/1.0 reply has a Message
    Digest 5 (MD5) Response Authenticator in octets 4-19 instead.
    """
    sock.sendall(access_request(token))
    reply = read_packet(sock)
    require(len(reply) >= 20, "No reply to the RADIUS/1.1 request")
    require(reply[0] == PW_ACCESS_ACCEPT,
            f"Reply code is {reply[0]}, expected Access-Accept")
    require(reply[4:8] == struct.pack('!I', token) and reply[8:20] == bytes(12),
            "Reply is not RADIUS/1.1, the server did not record the"
            " negotiated ALPN on this connection")


def scenario_require(radiusd: Radiusd, ports: dict[str, int]) -> None:
    """A client offers RADIUS/1.1 to a listener which requires RADIUS/1.1."""
    try:
        tls = handshake(connect(ports['require']), alpn=True)
    except (ssl.SSLError, ConnectionError) as error:
        raise TestFailure(f"TLS handshake failed: {error}") from error

    with tls:
        require(tls.selected_alpn_protocol() == ALPN,
                f"Negotiated ALPN {tls.selected_alpn_protocol()!r}")
        check_radiusv11_reply(tls, 0x11223344)


def scenario_require_no_alpn(radiusd: Radiusd, ports: dict[str, int]) -> None:
    """A client which does not send ALPN connects to a listener which requires RADIUS/1.1.

    The scenario passes when the handshake fails, or when the server does not
    reply to the request.
    """
    try:
        tls = handshake(connect(ports['require']), alpn=False)
    except (ssl.SSLError, ConnectionError):
        return

    with tls:
        tls.sendall(access_request(0x11223344))
        require(read_packet(tls) == b'',
                "Got a reply on a connection which did not negotiate"
                " RADIUS/1.1")

    require(radiusd.alive(), "radiusd exited")


def scenario_allow_interleave(radiusd: Radiusd, ports: dict[str, int]) -> None:
    """The first connection negotiates ALPN after the server accepts the second.

    The server must record the result on the first connection, and not on the
    second connection.
    """
    accepted = radiusd.count(ACCEPT)
    first = connect(ports['allow'])
    second = connect(ports['allow'])
    require(radiusd.wait_for(ACCEPT, TIMEOUT, accepted + 2),
            "radiusd did not accept both connections")

    with second, handshake(first, alpn=True) as tls:
        require(tls.selected_alpn_protocol() == ALPN,
                f"Negotiated ALPN {tls.selected_alpn_protocol()!r}")
        check_radiusv11_reply(tls, 0x55667788)


def scenario_allow_freed(radiusd: Radiusd, ports: dict[str, int]) -> None:
    """The first connection negotiates ALPN after the second connection closes.

    The server frees the listener of the second connection before the first
    connection negotiates ALPN.
    """
    accepted = radiusd.count(ACCEPT)
    closed = radiusd.count(CLOSED)
    first = connect(ports['allow'])
    second = connect(ports['allow'])
    require(radiusd.wait_for(ACCEPT, TIMEOUT, accepted + 2),
            "radiusd did not accept both connections")

    second.close()
    require(radiusd.wait_for(CLOSED, TIMEOUT, closed + 1),
            "radiusd did not free the listener of the second connection")

    try:
        with handshake(first, alpn=True) as tls:
            require(tls.selected_alpn_protocol() == ALPN,
                    f"Negotiated ALPN {tls.selected_alpn_protocol()!r}")
            check_radiusv11_reply(tls, 0x99aabbcc)
    except (ssl.SSLError, ConnectionError) as error:
        raise TestFailure(f"TLS handshake failed: {error}") from error

    require(radiusd.alive(), "radiusd exited")


# ACCEPT matches the line that radiusd writes when radiusd accepts a
# connection.  CLOSED matches the line that radiusd writes just before
# radiusd frees the listener of a connection.
ACCEPT = r"Listening on auth from client \(127\.0\.0\.1, \d+\)"
CLOSED = r"cleaning up socket auth from client \(127\.0\.0\.1, \d+\)"

SCENARIOS = {
    'require': scenario_require,
    'require-no-alpn': scenario_require_no_alpn,
    'allow-interleave': scenario_allow_interleave,
    'allow-freed': scenario_allow_freed,
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--radiusd', required=True,
                        help="command that runs radiusd")
    parser.add_argument('--dictdir', required=True)
    parser.add_argument('--conf-dir', required=True)
    parser.add_argument('--out-dir', required=True)
    parser.add_argument('scenario', choices=sorted(SCENARIOS))
    args = parser.parse_args()

    out_dir = os.path.abspath(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)
    make_certificate(out_dir)

    ports = {'require': free_tcp_port(), 'allow': free_tcp_port()}

    # Make the allocator overwrite freed memory, so that a read of a freed
    # listener returns the fill byte instead of the old contents.
    # MallocScribble is for macOS, and MALLOC_PERTURB_ is for glibc.
    env = {
        'TEST_DIR': out_dir,
        'TEST_REQUIRE_PORT': str(ports['require']),
        'TEST_ALLOW_PORT': str(ports['allow']),
        'MallocScribble': '1',
        'MALLOC_PERTURB_': '85',
    }

    radiusd = Radiusd(args.radiusd, args.dictdir, args.conf_dir, env,
                      os.path.join(out_dir, 'radiusd.log'))
    try:
        radiusd.start(10)
        SCENARIOS[args.scenario](radiusd, ports)
    except TestFailure as error:
        print(f"FAILED {args.scenario}: {error}")
        print(radiusd.tail())
        print(f"radiusd output is in {radiusd.log_path}")
        return 1
    finally:
        radiusd.stop()

    return 0


if __name__ == '__main__':
    sys.exit(main())
