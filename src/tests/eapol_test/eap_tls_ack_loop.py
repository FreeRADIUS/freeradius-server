#!/usr/bin/env python3
#
#  Test that the server rejects an ACK loop in EAP-TLS.  An ACK is an EAP-TLS packet with no data, which
#  asks the other side for the next fragment.  In an ACK loop, the client replies to the server's ACK with
#  an ACK.
#
#  The wpa_supplicant test client (eapol_test) cannot send an ACK in reply to an ACK.  Because of that
#  limit, this program sends the RADIUS and EAP packets itself.  Because the fragment in step 2 does not
#  complete a TLS record, the server ACKs the fragment without running a handshake round.  Because no
#  handshake round runs, the program does not need to implement TLS.
#
#  1. Send an EAP-Response/Identity, and receive the EAP-TLS Start.
#  2. Send the first fragment of a TLS message, with the Length (L) and More (M) flags set.  The fragment
#     holds only part of one TLS record, and the server replies with an ACK.
#  3. Send an ACK in reply to the server's ACK.
#  4. Check that the server replies with an Access-Reject that holds an EAP-Failure.  Then check that the
#     server log contains the message in `SERVER_MESSAGE`.
#
#  With the `start` argument, the program checks a second ACK loop instead:
#
#  1. Send an EAP-Response/Identity, and receive the EAP-TLS Start.
#  2. Send an ACK in reply to the EAP-TLS Start.  The server has no TLS data to send, and replies with an
#     ACK.  The server logs a warning, and the session continues.
#  3. Send an ACK in reply to the server's ACK.
#  4. Check that the server replies with an Access-Reject that holds an EAP-Failure.  Then check that the
#     server log contains the messages in `SERVER_ACK_MESSAGE` and `SERVER_MESSAGE`.
#
#  Usage: eap_tls_ack_loop.py [start] <port> <secret> <server log>
#
#  The program exits 0 when the server rejects the ACK loop, and 1 otherwise.
#
import hashlib
import hmac
import os
import socket
import struct
import sys

USER_NAME = b"user@example.org"

RADIUS_ACCESS_REQUEST = 1
RADIUS_ACCESS_REJECT = 3
RADIUS_ACCESS_CHALLENGE = 11

ATTR_USER_NAME = 1
ATTR_STATE = 24
ATTR_EAP_MESSAGE = 79
ATTR_MESSAGE_AUTHENTICATOR = 80

EAP_REQUEST = 1
EAP_RESPONSE = 2
EAP_FAILURE = 4

EAP_TYPE_IDENTITY = 1
EAP_TYPE_TLS = 13

TLS_FLAG_LENGTH = 0x80
TLS_FLAG_MORE = 0x40
TLS_FLAG_START = 0x20

#
#  The server writes this message to the server log when the peer sends an ACK in reply to an ACK.
#  The text is in eap_tls_verify(), in src/lib/eap/tls.c.
#
SERVER_MESSAGE = "Peer sent an ACK in reply to our ACK"

#
#  The server writes this message to the server log when the server sends an ACK in reply to the peer's ACK.
#  The text is in eap_tls_compose(), in src/lib/eap/tls.c.
#
SERVER_ACK_MESSAGE = "We are sending an ACK in reply to the peer's ACK"


def fail(message):
    print("FAIL: " + message)
    sys.exit(1)


def attr(attr_type, value):
    return struct.pack("!BB", attr_type, len(value) + 2) + value


def eap_attrs(eap):
    """Split an EAP packet into EAP-Message attributes, each holding at most 253 octets of the packet."""
    out = b""
    for i in range(0, len(eap), 253):
        out += attr(ATTR_EAP_MESSAGE, eap[i:i + 253])
    return out


def access_request(secret, ident, eap, state):
    """Build an Access-Request with a Message-Authenticator.

    `config/servers.conf` sets `require_message_authenticator = yes` for the `eapol_test` client.
    """
    authenticator = os.urandom(16)
    attrs = attr(ATTR_USER_NAME, USER_NAME) + eap_attrs(eap)
    if state is not None:
        attrs += attr(ATTR_STATE, state)
    attrs += attr(ATTR_MESSAGE_AUTHENTICATOR, b"\x00" * 16)

    packet = struct.pack("!BBH", RADIUS_ACCESS_REQUEST, ident, 20 + len(attrs)) + authenticator + attrs
    mac = hmac.new(secret, packet, hashlib.md5).digest()
    return packet[:-16] + mac


def parse_reply(packet):
    """Return the RADIUS code, the reassembled EAP packet, and the State attribute of a reply."""
    code, _, length = struct.unpack("!BBH", packet[:4])
    eap = b""
    state = None
    p = 20
    while p < length:
        attr_type, attr_len = struct.unpack("!BB", packet[p:p + 2])
        value = packet[p + 2:p + attr_len]
        if attr_type == ATTR_EAP_MESSAGE:
            eap += value
        elif attr_type == ATTR_STATE:
            state = value
        p += attr_len
    return code, eap, state


def exchange(sock, secret, ident, eap, state):
    sock.send(access_request(secret, ident, eap, state))
    try:
        reply = sock.recv(4096)
    except socket.timeout:
        fail("the server did not reply to RADIUS ID %d" % ident)
    if reply[1] != ident:
        fail("reply has RADIUS ID %d, expected %d" % (reply[1], ident))
    return parse_reply(reply)


def eap_response(eap_id, eap_type, data):
    return struct.pack("!BBHB", EAP_RESPONSE, eap_id, 5 + len(data), eap_type) + data


def check_server_log(server_log, messages):
    with open(server_log, errors="replace") as f:
        text = f.read()
    for message in messages:
        if message not in text:
            fail("the server log %s does not contain \"%s\"" % (server_log, message))


def check_reject(code, eap):
    if code != RADIUS_ACCESS_REJECT:
        fail("expected an Access-Reject after the ACK loop, received RADIUS code %d" % code)
    if len(eap) < 4 or eap[0] != EAP_FAILURE:
        fail("expected an EAP-Failure in the Access-Reject, received EAP packet %s" % eap.hex())


def ack_after_start(sock, secret, server_log, eap, state):
    """Steps 2 to 4 of the `start` test."""
    #
    #  2. Send an ACK in reply to the EAP-TLS Start.  The server has no TLS data, so the server replies
    #     with an EAP-TLS packet which holds no TLS data.  With TLS 1.3, the packet has no Length (L) flag.
    #     Otherwise, the packet can have the L flag and a TLS Message Length of 0.
    #
    code, eap, state = exchange(sock, secret, 2, eap_response(eap[1], EAP_TYPE_TLS, b"\x00"), state)
    if code != RADIUS_ACCESS_CHALLENGE:
        fail("expected an Access-Challenge after the ACK, received RADIUS code %d" % code)
    if len(eap) not in (6, 10) or eap[0] != EAP_REQUEST or eap[4] != EAP_TYPE_TLS or (eap[5] & TLS_FLAG_MORE):
        fail("expected an EAP-TLS packet with no TLS data, received EAP packet %s" % eap.hex())
    print("Received EAP-TLS ACK")

    #
    #  3. Send an ACK in reply to the server's ACK.
    #
    code, eap, state = exchange(sock, secret, 3, eap_response(eap[1], EAP_TYPE_TLS, b"\x00"), state)

    #
    #  4. Check that the server rejects the session, and that the server log contains both messages.
    #
    check_reject(code, eap)
    check_server_log(server_log, [SERVER_ACK_MESSAGE, SERVER_MESSAGE])

    print("ACK loop rejected")
    return 0


def main():
    args = sys.argv[1:]
    scenario = "fragment"
    if len(args) == 4 and args[0] == "start":
        scenario = args.pop(0)
    if len(args) != 3:
        fail("usage: eap_tls_ack_loop.py [start] <port> <secret> <server log>")

    port = int(args[0])
    secret = args[1].encode()
    server_log = args[2]

    sock = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
    sock.settimeout(5)
    sock.connect(("127.0.0.1", port))

    #
    #  1. Send an EAP-Response/Identity, and receive the EAP-TLS Start.
    #
    code, eap, state = exchange(sock, secret, 1, eap_response(0, EAP_TYPE_IDENTITY, USER_NAME), None)
    if code != RADIUS_ACCESS_CHALLENGE:
        fail("expected an Access-Challenge after the Identity, received RADIUS code %d" % code)
    if len(eap) < 6 or eap[0] != EAP_REQUEST or eap[4] != EAP_TYPE_TLS or not (eap[5] & TLS_FLAG_START):
        fail("expected an EAP-TLS Start, received EAP packet %s" % eap.hex())
    print("Received EAP-TLS Start")

    if scenario == "start":
        return ack_after_start(sock, secret, server_log, eap, state)

    #
    #  2. Send the first fragment of a 4000-octet TLS message.  The fragment holds the 5-octet header of a TLS
    #     record with a 3995-octet body, then the first 1095 octets of the body.
    #
    #     The server rejects a fragment that has the M flag set and is shorter than `min_fragment_size`
    #     (1020 octets by default).  The 1110-octet EAP packet is longer than that default.
    #
    total_len = 4000
    record = struct.pack("!BHH", 0x16, 0x0301, total_len - 5) + os.urandom(1095)
    data = struct.pack("!BI", TLS_FLAG_LENGTH | TLS_FLAG_MORE, total_len) + record
    code, eap, state = exchange(sock, secret, 2, eap_response(eap[1], EAP_TYPE_TLS, data), state)
    if code != RADIUS_ACCESS_CHALLENGE:
        fail("expected an Access-Challenge after the first fragment, received RADIUS code %d" % code)
    if len(eap) != 6 or eap[0] != EAP_REQUEST or eap[4] != EAP_TYPE_TLS or (eap[5] & 0xe0):
        fail("expected an EAP-TLS ACK, received EAP packet %s" % eap.hex())
    print("Received EAP-TLS ACK")

    #
    #  3. Send an ACK in reply to the server's ACK.
    #
    code, eap, state = exchange(sock, secret, 3, eap_response(eap[1], EAP_TYPE_TLS, b"\x00"), state)

    #
    #  4. Check that the server replies with an Access-Reject that holds an EAP-Failure, and that the server
    #     log contains `SERVER_MESSAGE`.
    #
    check_reject(code, eap)
    check_server_log(server_log, [SERVER_MESSAGE])

    print("ACK loop rejected")
    return 0


if __name__ == "__main__":
    sys.exit(main())
