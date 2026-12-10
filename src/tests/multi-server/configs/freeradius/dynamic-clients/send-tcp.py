#!/usr/bin/env python3
"""Send one Access-Request over TCP from the client container and report the outcome.

Usage:
    send-tcp.py <step> <source octet> <server> <port> <secret> [<timeout seconds>]

The script binds to the alias of the container whose address ends in
the source octet, connects to the server, and sends an Access-Request for
the user `bob` with the password `hello`.  The request carries
`NAS-Identifier = "<step>"` and a Message-Authenticator.  The script waits
up to the timeout (default 1 second) for a reply, and then appends the
line

    client-<step> {"exit_code": N, "attempts": 1, "reply_count": N, "replies": "<code>", "reply_message": ""}

to the file that the test framework watches.  The fields have the same
meaning as the fields that `send.sh` writes.  `exit_code` is 0 when a
reply arrived, and 1 when the server did not reply.

`send.sh` runs radclient, and radclient does not bind a TCP socket to the
address that the `-C` option names.  The script therefore opens the TCP
socket itself.
"""

import hashlib
import hmac
import os
import select
import socket
import struct
import subprocess
import sys

INTERFACE = "eth0"

ACCESS_REQUEST = 1
REPLY_NAMES = {2: "Access-Accept", 3: "Access-Reject", 11: "Access-Challenge"}

ATTR_USER_NAME = 1
ATTR_USER_PASSWORD = 2
ATTR_NAS_IDENTIFIER = 32
ATTR_MESSAGE_AUTHENTICATOR = 80


def alias_address(octet):
    """Return the alias of the interface whose address ends in the octet."""
    output = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", INTERFACE],
                            check=True, capture_output=True, text=True).stdout
    own = output.splitlines()[0].split()[3].split("/")[0]

    return own.rsplit(".", 1)[0] + "." + octet


def attribute(number, value):
    return bytes([number, 2 + len(value)]) + value


def user_password(password, secret, authenticator):
    """Encode User-Password as RFC 2865 Section 5.2 describes, for a password of up to 16 bytes."""
    padded = password + bytes(16 - len(password))
    mask = hashlib.md5(secret + authenticator).digest()

    return bytes(a ^ b for a, b in zip(padded, mask))


def access_request(step, secret):
    authenticator = os.urandom(16)
    attributes = (
        attribute(ATTR_USER_NAME, b"bob") +
        attribute(ATTR_USER_PASSWORD, user_password(b"hello", secret, authenticator)) +
        attribute(ATTR_NAS_IDENTIFIER, step.encode()) +
        attribute(ATTR_MESSAGE_AUTHENTICATOR, bytes(16))
    )
    header = struct.pack("!BBH", ACCESS_REQUEST, 1, 20 + len(attributes)) + authenticator
    mac = hmac.new(secret, header + attributes, hashlib.md5).digest()

    return header + attributes[:-16] + mac


def main():
    step, octet, server, port, secret = sys.argv[1:6]
    timeout = float(sys.argv[6]) if len(sys.argv) > 6 else 1.0

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((alias_address(octet), 0))
    sock.connect((server, int(port)))
    sock.sendall(access_request(step, secret.encode()))

    reply = b""
    readable, _, _ = select.select([sock], [], [], timeout)
    if readable:
        reply = sock.recv(4096)
    sock.close()

    code = REPLY_NAMES.get(reply[0], str(reply[0])) if reply else ""
    trigger_file = f"/var/run/multi-server/{os.environ['TEST_PROJECT_NAME']}.txt"
    with open(trigger_file, "a") as f:
        f.write(f'client-{step} {{"exit_code": {0 if reply else 1}, "attempts": 1, '
                f'"reply_count": {1 if reply else 0}, "replies": "{code}", "reply_message": ""}}\n')


if __name__ == "__main__":
    main()
