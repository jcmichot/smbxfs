"""Loopback-only test relay. Record SMB2 header accounting, never payloads."""

import socket
import selectors
import struct
import sys
import csv

out = csv.writer(sys.stdout)
out.writerow(
    ["direction", "cmd", "mid", "charge", "grant", "pending", "balance", "inflight"]
)
listen = socket.socket()
listen.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
listen.bind(("127.0.0.1", 7446))
listen.listen(1)
client, _ = listen.accept()
server = socket.create_connection(("127.0.0.1", 7445))
sel = selectors.DefaultSelector()
for s in (client, server):
    sel.register(s, selectors.EVENT_READ)
# This lab trace assumes one clear SMB2 header per transport record.
# It does not decode encrypted transforms or walk compound requests.
# TCP segments in each direction may end in the middle of a record.
buf = {client: b"", server: b""}
balance = 1
active = {}
while True:
    for key, _ in sel.select():
        src = key.fileobj
        dst = server if src == client else client
        b = src.recv(65536)
        if not b:
            sys.exit(0)
        buf[src] += b
        while len(buf[src]) >= 4:
            n = int.from_bytes(buf[src][:4], "big")
            if len(buf[src]) < n + 4:
                break
            # The transport size is big-endian and excludes its own four bytes.
            # The SMB2 command, credit fields and MessageId are little-endian.
            head = buf[src][4:68]
            buf[src] = buf[src][4 + n :]
            assert head[:4] == b"\xfeSMB"
            cmd, credit = struct.unpack_from("<HH", head, 12)
            mid = struct.unpack_from("<Q", head, 24)[0]
            pending = int(src == server and int.from_bytes(head[8:12], "little") == 259)
            debit = grant = 0
            if src == client:
                # A zero CreditCharge on the older dialect still consumes one
                # sequence number. Track only the first MessageId of a reservation.
                debit = max(1, int.from_bytes(head[6:8], "little"))
                assert mid not in active
                active[mid] = 0
                balance -= debit
            else:
                grant = credit
                # Keep a pending grant on the active request. Only the final
                # reply retires it. Balance and inflight describe different limits.
                if pending:
                    active[mid] = credit
                else:
                    balance += active.pop(mid) + credit
            out.writerow(
                [
                    "tx" if src == client else "rx",
                    cmd,
                    mid,
                    debit,
                    grant,
                    pending,
                    balance,
                    len(active),
                ]
            )
        dst.sendall(b)
