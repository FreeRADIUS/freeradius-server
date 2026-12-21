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
import hashlib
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
SECRET = b'radsec'
ALPN = "radius/1.1"
TIMEOUT = 5

PW_ACCESS_REQUEST = 1
PW_ACCESS_ACCEPT = 2
PW_USER_NAME = 1
PW_USER_PASSWORD = 2
PW_MESSAGE_AUTHENTICATOR = 80
PW_ACCESS_CHALLENGE = 11
PW_PROXY_STATE = 33
PW_EAP_MESSAGE = 79

# `EAP_REQUEST_IDENTITY` holds an Extensible Authentication Protocol (EAP)
# Request/Identity packet, with Code 1, Identifier 1, Length 5, and Type 1.
EAP_REQUEST_IDENTITY = bytes([1, 1, 0, 5, 1])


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
    """Return a TCP port on 127.0.0.1 which no process was using when the function checked the port."""
    with socket.socket(socket.AF_INET, socket.SOCK_STREAM) as sock:
        sock.bind(('127.0.0.1', 0))
        return sock.getsockname()[1]


def free_udp_port() -> int:
    """Return a UDP port on 127.0.0.1 which no process was using when the function checked the port."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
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


def tls_context(alpn: bool,
                version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3
                ) -> ssl.SSLContext:
    """Return a client context which uses only TLS `version`.

    When `alpn` is True, the context offers `radius/1.1` in ALPN.  When
    `alpn` is False, the context does not send ALPN.
    """
    ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_CLIENT)
    ctx.check_hostname = False
    ctx.verify_mode = ssl.CERT_NONE
    ctx.minimum_version = version
    ctx.maximum_version = version
    if alpn:
        ctx.set_alpn_protocols([ALPN])
    return ctx


def connect(port: int) -> socket.socket:
    """Open a TCP connection, and do not start TLS."""
    sock = socket.create_connection(('127.0.0.1', port), TIMEOUT)
    sock.settimeout(TIMEOUT)
    return sock


def handshake(sock: socket.socket, alpn: bool,
              version: ssl.TLSVersion = ssl.TLSVersion.TLSv1_3
              ) -> ssl.SSLSocket:
    """Run the TLS handshake on a connection from connect()."""
    return tls_context(alpn, version).wrap_socket(sock)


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


def access_request_v10(identifier: int, vector: bytes) -> bytes:
    """Return a RADIUS/1.0 Access-Request with only User-Name."""
    attrs = struct.pack('!BB', PW_USER_NAME, 5) + b'bob'
    return struct.pack('!BBH', PW_ACCESS_REQUEST, identifier,
                       20 + len(attrs)) + vector + attrs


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


def check_radiusv10_reply(sock: ssl.SSLSocket) -> None:
    """Send a RADIUS/1.0 request, and check that the reply is RADIUS/1.0."""
    vector = os.urandom(16)
    sock.sendall(access_request_v10(7, vector))
    reply = read_packet(sock)

    require(len(reply) >= 20, "No reply to the RADIUS/1.0 request")
    require(reply[0] == PW_ACCESS_ACCEPT and reply[1] == 7,
            f"Reply code {reply[0]} id {reply[1]}, expected Access-Accept"
            " id 7")
    expected = hashlib.md5(reply[:4] + vector + reply[20:] + SECRET).digest()
    require(reply[4:20] == expected,
            "Reply is not RADIUS/1.0, the Response Authenticator is wrong")


def scenario_require_tls12(radiusd: Radiusd, ports: dict[str, int]) -> None:
    """A client offers RADIUS/1.1 over TLS 1.2 to a listener which requires RADIUS/1.1.

    Because RADIUS/1.1 requires TLS 1.3, the server must not select an ALPN
    protocol.  The scenario passes in either of two cases:

      1. The handshake fails.
      2. The server does not select an ALPN protocol, and does not reply to
         the request which the scenario sends.
    """
    try:
        tls = handshake(connect(ports['require']), alpn=True,
                        version=ssl.TLSVersion.TLSv1_2)
    except (ssl.SSLError, ConnectionError):
        return

    with tls:
        require(tls.selected_alpn_protocol() is None,
                f"Server selected ALPN {tls.selected_alpn_protocol()!r}"
                " over TLS 1.2")
        tls.sendall(access_request(0x11223344))
        require(read_packet(tls) == b'',
                "Got a reply on a TLS 1.2 connection to a listener which"
                " requires RADIUS/1.1")

    require(radiusd.alive(), "radiusd exited")


def scenario_allow_tls12_alpn(radiusd: Radiusd, ports: dict[str, int]) -> None:
    """A client offers RADIUS/1.1 over TLS 1.2 to a listener which allows RADIUS/1.1.

    Because RADIUS/1.1 requires TLS 1.3, the server must not select an ALPN
    protocol.  After the handshake, the server must use RADIUS/1.0.
    """
    with handshake(connect(ports['tls12']), alpn=True,
                   version=ssl.TLSVersion.TLSv1_2) as tls:
        require(tls.selected_alpn_protocol() is None,
                f"Server selected ALPN {tls.selected_alpn_protocol()!r}"
                " over TLS 1.2")
        check_radiusv10_reply(tls)


def scenario_allow_tls12_radius10(radiusd: Radiusd,
                                  ports: dict[str, int]) -> None:
    """A client which does not send ALPN uses RADIUS/1.0 over TLS 1.2."""
    with handshake(connect(ports['tls12']), alpn=False,
                   version=ssl.TLSVersion.TLSv1_2) as tls:
        require(tls.selected_alpn_protocol() is None,
                f"Negotiated ALPN {tls.selected_alpn_protocol()!r}")
        check_radiusv10_reply(tls)


class TlsHomeServer:
    """A TLS home server which accepts one connection from radiusd.

    The home server accepts only the TLS version in `version`.  When `alpn` is
    True, the home server selects `radius/1.1` if radiusd offers `radius/1.1`.
    The home server reads the first RADIUS packet which radiusd sends.

    When `reply` is None, the home server does not reply.  Otherwise, the
    home server passes the request to `reply`, sends the result to radiusd,
    and then waits for radiusd to close the connection.  `closed` is True
    when radiusd closes the connection, and False when a read waits
    `TIMEOUT` seconds without data.
    """

    def __init__(self, out_dir: str, version: ssl.TLSVersion, alpn: bool):
        self.ctx = ssl.SSLContext(ssl.PROTOCOL_TLS_SERVER)
        self.ctx.load_cert_chain(os.path.join(out_dir, 'server.pem'),
                                 os.path.join(out_dir, 'server.key'))
        self.ctx.minimum_version = version
        self.ctx.maximum_version = version
        if alpn:
            self.ctx.set_alpn_protocols([ALPN])

        self.listener = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
        self.listener.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
        self.listener.bind(('127.0.0.1', 0))
        self.listener.listen(1)
        self.listener.settimeout(TIMEOUT)
        self.port = self.listener.getsockname()[1]

        self.done = threading.Event()
        self.selected: str = None
        self.packet: bytes = b''
        self.error: str = None
        self.reply = None
        self.closed = False

    def start(self) -> None:
        threading.Thread(target=self._run, daemon=True).start()

    def _run(self) -> None:
        try:
            conn, _ = self.listener.accept()
            conn.settimeout(TIMEOUT)
            with self.ctx.wrap_socket(conn, server_side=True) as tls:
                self.selected = tls.selected_alpn_protocol()
                self.packet = read_packet(tls)
                if self.reply and self.packet:
                    tls.sendall(self.reply(self.packet))
                    self.closed = wait_for_close(tls)
        except (OSError, ssl.SSLError) as error:
            self.error = str(error)
        finally:
            self.listener.close()
            self.done.set()


def wait_for_close(sock: ssl.SSLSocket) -> bool:
    """Return True when the peer closes `sock`, False when a read times out.

    `wait_for_close()` discards any data which the peer sends.  Each read
    uses the timeout of `sock`, and data from the peer restarts the timeout.
    """
    while True:
        try:
            if not sock.recv(4096):
                return True
        except socket.timeout:
            return False
        except (ConnectionError, ssl.SSLError):
            return True


def proxy_request(port: int) -> None:
    """Send one RADIUS/1.0 Access-Request to the UDP listener of radiusd."""
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.sendto(access_request_v10(1, os.urandom(16)), ('127.0.0.1', port))


def run_proxy(home: TlsHomeServer, port: int) -> None:
    """Start `home`, then send one request to the UDP listener on `port`.

    radiusd proxies the request to `home`.  `run_proxy` then waits until
    `home` sets `home.done`, and raises `TestFailure` when `home` does not
    set `home.done` within `TIMEOUT * 2` seconds.
    """
    home.start()
    proxy_request(port)
    require(home.done.wait(TIMEOUT * 2), "The home server did not finish")


def is_radiusv11(packet: bytes) -> bool:
    """Return True when octet 1 and octets 8-19 (counting from 0) of `packet` are zero.

    A RADIUS/1.1 packet has zeros in those octets.
    """
    return packet[1] == 0 and packet[8:20] == bytes(12)


def scenario_proxy_allow_tls13(radiusd: Radiusd, ports: dict[str, int],
                               home: TlsHomeServer) -> None:
    """radiusd sends RADIUS/1.0 to `tls_home`, which has `radiusv1_1 = allow`.

    The `tls_home` home server in `radiusd.conf` has `radiusv1_1 = allow`.
    The home server uses TLS 1.3, and selects RADIUS/1.1 when radiusd offers
    RADIUS/1.1.  Because radiusd does not negotiate RADIUS/1.1 on outgoing
    connections with `radiusv1_1 = allow`, radiusd must not send ALPN, and
    must send RADIUS/1.0 to the home server.
    """
    run_proxy(home, ports['proxy'])
    require(home.selected is None, f"Home server selected {home.selected!r}")
    require(len(home.packet) >= 20,
            f"radiusd did not send a request to the home server: {home.error}")
    require(not is_radiusv11(home.packet), "radiusd did not send RADIUS/1.0")


def scenario_proxy_require_tls13(radiusd: Radiusd, ports: dict[str, int],
                                 home: TlsHomeServer) -> None:
    """radiusd sends RADIUS/1.1 to `tls_home_require` over TLS 1.3.

    The `tls_home_require` home server in `radiusd.conf` has
    `radiusv1_1 = require`.  The home server selects RADIUS/1.1 over TLS 1.3.
    radiusd must send RADIUS/1.1 to the home server, including in the first
    request on the connection.
    """
    run_proxy(home, ports['proxy_require'])
    require(home.selected == ALPN, f"Home server selected {home.selected!r}")
    require(len(home.packet) >= 20,
            f"radiusd did not send a request to the home server: {home.error}")
    require(is_radiusv11(home.packet), "radiusd did not send RADIUS/1.1")


def scenario_proxy_require_no_alpn(radiusd: Radiusd, ports: dict[str, int],
                                   home: TlsHomeServer) -> None:
    """radiusd closes the connection when `tls_home_require` does not select ALPN.

    The `tls_home_require` home server in `radiusd.conf` has
    `radiusv1_1 = require`.  The home server uses TLS 1.3, and does not
    select an ALPN protocol.  radiusd must close the connection to the home
    server without sending a request.
    """
    run_proxy(home, ports['proxy_require'])
    require(home.selected is None, f"Home server selected {home.selected!r}")
    require(home.packet == b'',
            "radiusd sent a request to a home server which did not select"
            " RADIUS/1.1")
    require(radiusd.alive(), "radiusd exited")


def scenario_proxy_require_tls12_alpn(radiusd: Radiusd,
                                      ports: dict[str, int],
                                      home: TlsHomeServer) -> None:
    """radiusd does not use RADIUS/1.1 over TLS 1.2 with `tls_home_require`.

    The `tls_home_require` home server in `radiusd.conf` has
    `radiusv1_1 = require`.  The home server selects RADIUS/1.1 over TLS 1.2.
    Because RADIUS/1.1 requires TLS 1.3, radiusd must close the connection
    to the home server without sending a request.
    """
    run_proxy(home, ports['proxy_require'])
    require(home.selected == ALPN, f"Home server selected {home.selected!r}")
    require(home.packet == b'',
            "radiusd sent a request to a home server which selected"
            " RADIUS/1.1 over TLS 1.2")
    require(radiusd.alive(), "radiusd exited")


def scenario_proxy_tls12(radiusd: Radiusd, ports: dict[str, int],
                         home: TlsHomeServer) -> None:
    """radiusd sends RADIUS/1.0 to `tls_home` over TLS 1.2.

    The `tls_home` home server in `radiusd.conf` has `radiusv1_1 = allow`.
    The home server uses TLS 1.2, and does not select an ALPN protocol.
    radiusd must send RADIUS/1.0 to the home server.
    """
    run_proxy(home, ports['proxy'])
    require(home.selected is None, f"Home server selected {home.selected!r}")
    require(len(home.packet) >= 20,
            f"radiusd did not send a request to the home server: {home.error}")
    require(not is_radiusv11(home.packet), "radiusd did not send RADIUS/1.0")


def reply_v10(request: bytes, length: int, attrs: bytes = b'') -> bytes:
    """Return a RADIUS/1.0 Access-Accept for `request`, ending with `attrs`.

    The Length field holds `length`, and not the length of the reply.
    Because radiusd must reject the reply before radiusd checks the Response
    Authenticator, the Response Authenticator is zero.
    """
    return struct.pack('!BBH', PW_ACCESS_ACCEPT, request[1],
                       length) + bytes(16) + attrs


def run_proxy_bad_reply(radiusd: Radiusd, ports: dict[str, int],
                        home: TlsHomeServer, port: int) -> None:
    """Check that radiusd survives an invalid reply from `home`.

    1. Send one request to the UDP listener on `port`.  radiusd proxies the
       request to `home`.  `home` then passes the request to `home.reply`,
       and sends the result to radiusd.
    2. Check that radiusd closes the connection to `home`.
    3. Check that radiusd still completes a TLS connection on the `require`
       listener, and replies to a request on the new connection.  A radiusd
       which loops forever on the invalid reply fails step 3.
    """
    home.start()
    proxy_request(port)
    require(home.done.wait(TIMEOUT * 3), "The home server did not finish")
    require(len(home.packet) >= 20,
            f"radiusd did not send a request to the home server: {home.error}")
    require(home.closed, "radiusd did not close the connection to the home"
            " server after an invalid reply")
    require(radiusd.alive(), "radiusd exited")
    scenario_require(radiusd, ports)


def scenario_proxy_reply_length_3(radiusd: Radiusd, ports: dict[str, int],
                                  home: TlsHomeServer) -> None:
    """A RADIUS/1.0 reply has a Length field of 3, and is 4 octets long.

    A RADIUS packet is at least 20 octets long.  radiusd must close the
    connection to the home server.
    """
    home.reply = lambda request: reply_v10(request, 3)[:4]
    run_proxy_bad_reply(radiusd, ports, home, ports['proxy'])


def scenario_proxy_reply_short(radiusd: Radiusd, ports: dict[str, int],
                               home: TlsHomeServer) -> None:
    """A RADIUS/1.0 reply is 19 octets long.

    A RADIUS packet is at least 20 octets long.  radiusd must close the
    connection to the home server.
    """
    home.reply = lambda request: reply_v10(request, 19)[:19]
    run_proxy_bad_reply(radiusd, ports, home, ports['proxy'])


def scenario_proxy_reply_zero_attr(radiusd: Radiusd, ports: dict[str, int],
                                   home: TlsHomeServer) -> None:
    """A RADIUS/1.0 reply has a User-Name attribute with a Length of 0.

    radiusd must close the connection to the home server, and must not loop
    forever on the attribute.
    """
    home.reply = lambda request: reply_v10(request, 22,
                                           bytes([PW_USER_NAME, 0]))
    run_proxy_bad_reply(radiusd, ports, home, ports['proxy'])


def scenario_proxy_reply_short_ma(radiusd: Radiusd, ports: dict[str, int],
                                  home: TlsHomeServer) -> None:
    """A RADIUS/1.0 reply ends with a 2-octet Message-Authenticator.

    A Message-Authenticator is 18 octets long.  radiusd must close the
    connection to the home server, and must not write past the end of the
    reply.
    """
    home.reply = lambda request: reply_v10(
        request, 22, bytes([PW_MESSAGE_AUTHENTICATOR, 2]))
    run_proxy_bad_reply(radiusd, ports, home, ports['proxy'])


def scenario_proxy_reply_v11_zero_ma(radiusd: Radiusd, ports: dict[str, int],
                                     home: TlsHomeServer) -> None:
    """A RADIUS/1.1 reply has a Message-Authenticator with a Length of 0.

    radiusd must close the connection to the home server, and must not loop
    forever on the attribute.
    """
    def reply(request: bytes) -> bytes:
        return (struct.pack('!BBH', PW_ACCESS_ACCEPT, 0, 22) + request[4:8]
                + bytes(12) + bytes([PW_MESSAGE_AUTHENTICATOR, 0]))

    home.reply = reply
    run_proxy_bad_reply(radiusd, ports, home, ports['proxy_require'])


def attributes(packet: bytes) -> list[tuple[int, bytes]]:
    """Return the attributes of `packet`, as `(type, value)` tuples.

    `attributes()` stops at the first attribute with a Length below 2.
    """
    attrs = []
    data = packet[20:struct.unpack('!H', packet[2:4])[0]]
    while len(data) >= 2 and data[1] >= 2:
        attrs.append((data[0], data[2:data[1]]))
        data = data[data[1]:]
    return attrs


def reply_v11_challenge(request: bytes) -> bytes:
    """Return a RADIUS/1.1 Access-Challenge for `request`, with an EAP-Message.

    The Access-Challenge holds the Token of `request`, and a copy of every
    Proxy-State attribute of `request`.  Because RADIUS/1.1 does not use the
    Message-Authenticator attribute, the Access-Challenge does not have a
    Message-Authenticator.
    """
    attrs = struct.pack('!BB', PW_EAP_MESSAGE,
                        2 + len(EAP_REQUEST_IDENTITY)) + EAP_REQUEST_IDENTITY
    for attr, value in attributes(request):
        if attr == PW_PROXY_STATE:
            attrs += struct.pack('!BB', attr, 2 + len(value)) + value

    return (struct.pack('!BBH', PW_ACCESS_CHALLENGE, 0, 20 + len(attrs))
            + request[4:8] + bytes(12) + attrs)


def scenario_proxy_reply_v11_eap(radiusd: Radiusd, ports: dict[str, int],
                                 home: TlsHomeServer) -> None:
    """radiusd accepts a RADIUS/1.1 Access-Challenge with an EAP-Message.

    The `tls_home_require` home server in `radiusd.conf` has
    `radiusv1_1 = require`.  The home server replies with an
    Access-Challenge which has an EAP-Message and no Message-Authenticator.
    `rad_packet_ok()` rejects a RADIUS/1.0 packet which has an EAP-Message
    and no Message-Authenticator.  Because RADIUS/1.1 does not use the
    Message-Authenticator attribute, `rad_packet_ok()` accepts a RADIUS/1.1
    packet which has an EAP-Message and no Message-Authenticator.  radiusd
    must send the Access-Challenge to the UDP client, and must keep the TLS
    connection to the home server open.
    """
    home.reply = reply_v11_challenge
    home.start()
    with socket.socket(socket.AF_INET, socket.SOCK_DGRAM) as sock:
        sock.settimeout(TIMEOUT)
        sock.sendto(access_request_v10(1, os.urandom(16)),
                    ('127.0.0.1', ports['proxy_require']))
        try:
            reply = sock.recv(4096)
        except socket.timeout:
            reply = b''

    require(len(reply) >= 20, "radiusd did not reply to the client")
    require(reply[0] == PW_ACCESS_CHALLENGE and reply[1] == 1,
            f"Reply code is {reply[0]} with ID {reply[1]}, expected"
            " Access-Challenge with ID 1")
    require((PW_EAP_MESSAGE, EAP_REQUEST_IDENTITY) in attributes(reply),
            "The reply to the client does not have the EAP-Message")
    require(home.done.wait(TIMEOUT * 3), "The home server did not finish")
    require(not home.closed, "radiusd closed the connection to the home"
            " server after a valid RADIUS/1.1 reply")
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
    'require-tls12': scenario_require_tls12,
    'allow-tls12-alpn': scenario_allow_tls12_alpn,
    'allow-tls12-radius10': scenario_allow_tls12_radius10,
}

# Each scenario in `PROXY_SCENARIOS` needs a TLS home server.  Each value is
# a tuple of:
#
#   1. The scenario function.
#   2. The only TLS version that the home server accepts.
#   3. Whether the home server selects RADIUS/1.1 when radiusd offers
#      RADIUS/1.1.
#   4. The key in `ports` which holds the port of the home server.  The key
#      `home` holds the port of `tls_home` in `radiusd.conf`, and the key
#      `home_require` holds the port of `tls_home_require`.
PROXY_SCENARIOS = {
    'proxy-allow-tls13': (scenario_proxy_allow_tls13, ssl.TLSVersion.TLSv1_3,
                          True, 'home'),
    'proxy-tls12': (scenario_proxy_tls12, ssl.TLSVersion.TLSv1_2, False,
                    'home'),
    'proxy-require-tls13': (scenario_proxy_require_tls13,
                            ssl.TLSVersion.TLSv1_3, True, 'home_require'),
    'proxy-require-no-alpn': (scenario_proxy_require_no_alpn,
                              ssl.TLSVersion.TLSv1_3, False, 'home_require'),
    'proxy-require-tls12-alpn': (scenario_proxy_require_tls12_alpn,
                                 ssl.TLSVersion.TLSv1_2, True,
                                 'home_require'),
    'proxy-reply-length-3': (scenario_proxy_reply_length_3,
                             ssl.TLSVersion.TLSv1_3, False, 'home'),
    'proxy-reply-short': (scenario_proxy_reply_short, ssl.TLSVersion.TLSv1_3,
                          False, 'home'),
    'proxy-reply-zero-attr': (scenario_proxy_reply_zero_attr,
                              ssl.TLSVersion.TLSv1_3, False, 'home'),
    'proxy-reply-short-ma': (scenario_proxy_reply_short_ma,
                             ssl.TLSVersion.TLSv1_3, False, 'home'),
    'proxy-reply-v11-zero-ma': (scenario_proxy_reply_v11_zero_ma,
                                ssl.TLSVersion.TLSv1_3, True, 'home_require'),
    'proxy-reply-v11-eap': (scenario_proxy_reply_v11_eap,
                            ssl.TLSVersion.TLSv1_3, True, 'home_require'),
}


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--radiusd', required=True,
                        help="command that runs radiusd")
    parser.add_argument('--dictdir', required=True)
    parser.add_argument('--conf-dir', required=True)
    parser.add_argument('--out-dir', required=True)
    parser.add_argument('scenario',
                        choices=sorted(list(SCENARIOS) + list(PROXY_SCENARIOS)))
    args = parser.parse_args()

    out_dir = os.path.abspath(args.out_dir)
    os.makedirs(out_dir, exist_ok=True)
    make_certificate(out_dir)

    ports = {'require': free_tcp_port(), 'allow': free_tcp_port(),
             'tls12': free_tcp_port(), 'proxy': free_udp_port(),
             'proxy_require': free_udp_port(), 'home': free_tcp_port(),
             'home_require': free_tcp_port()}

    home = None
    if args.scenario in PROXY_SCENARIOS:
        _, version, alpn, key = PROXY_SCENARIOS[args.scenario]
        home = TlsHomeServer(out_dir, version, alpn)
        ports[key] = home.port

    # Make the allocator overwrite freed memory, so that a read of a freed
    # listener returns the fill byte instead of the old contents.
    # MallocScribble is for macOS, and MALLOC_PERTURB_ is for glibc.
    env = {
        'TEST_DIR': out_dir,
        'TEST_REQUIRE_PORT': str(ports['require']),
        'TEST_ALLOW_PORT': str(ports['allow']),
        'TEST_TLS12_PORT': str(ports['tls12']),
        'TEST_PROXY_PORT': str(ports['proxy']),
        'TEST_HOME_PORT': str(ports['home']),
        'TEST_PROXY_REQUIRE_PORT': str(ports['proxy_require']),
        'TEST_HOME_REQUIRE_PORT': str(ports['home_require']),
        'MallocScribble': '1',
        'MALLOC_PERTURB_': '85',
    }

    radiusd = Radiusd(args.radiusd, args.dictdir, args.conf_dir, env,
                      os.path.join(out_dir, 'radiusd.log'))
    try:
        radiusd.start(10)
        if home:
            PROXY_SCENARIOS[args.scenario][0](radiusd, ports, home)
        else:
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
