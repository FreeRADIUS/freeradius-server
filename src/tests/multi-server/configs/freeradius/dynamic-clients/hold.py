#!/usr/bin/env python3
"""Open one TCP connection from the client container and send nothing on the connection.

Usage:
    hold.py <step> <source octet> <server> <port>

The script binds to the alias of the container whose address ends in
the source octet, connects to the server, and appends the line

    client-hold-<step> {"src": "<address>", "src_port": <port>}

to the file that the test framework watches.  The trigger tells the test
that the server has a connection from the alias on which no packet has
arrived.

The script then blocks in `recv()` and keeps the connection open.  When
the server closes the connection, the script appends the line

    client-hold-closed-<step> {"src": "<address>", "src_port": <port>}

and exits.  The script also exits when the test framework removes the
container.
"""

import os
import socket
import subprocess
import sys

INTERFACE = "eth0"


def alias_address(octet):
    """Return the alias of the interface whose address ends in the octet."""
    output = subprocess.run(["ip", "-4", "-o", "addr", "show", "dev", INTERFACE],
                            check=True, capture_output=True, text=True).stdout
    own = output.splitlines()[0].split()[3].split("/")[0]

    return own.rsplit(".", 1)[0] + "." + octet


def main():
    step, octet, server, port = sys.argv[1:5]

    sock = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
    sock.bind((alias_address(octet), 0))
    sock.connect((server, int(port)))
    src, src_port = sock.getsockname()

    trigger_file = f"/var/run/multi-server/{os.environ['TEST_PROJECT_NAME']}.txt"
    with open(trigger_file, "a") as f:
        f.write(f'client-hold-{step} {{"src": "{src}", "src_port": {src_port}}}\n')

    try:
        sock.recv(1)
    except OSError:
        pass

    with open(trigger_file, "a") as f:
        f.write(f'client-hold-closed-{step} {{"src": "{src}", "src_port": {src_port}}}\n')


if __name__ == "__main__":
    main()
