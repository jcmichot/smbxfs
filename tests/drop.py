"""Loopback test relay. Drop each connection during a large SMB write."""

import select
import socket
import sys

listen, backend = map(int, sys.argv[1:])
with socket.create_server(("127.0.0.1", listen)) as server:
    server.settimeout(240)
    # rcFault.example connects once per dialect. It bypasses this relay
    # when checking a fresh mount after each expected failure.
    for trial in range(2):
        client, _ = server.accept()
        with client, socket.create_connection(("127.0.0.1", backend)) as peer:
            sent = 0
            while True:
                ready, _, _ = select.select([client, peer], [], [], 30)
                if not ready:
                    raise TimeoutError("no transfer")
                for src in ready:
                    data = src.recv(16384)
                    if not data:
                        raise ConnectionError("premature EOF")
                    if src is client:
                        # Count all bytes received from the client, including setup.
                        # The chunk crossing the threshold is withheld from the server.
                        # DROP is therefore not a count of committed file bytes.
                        sent += len(data)
                        if sent >= 128 * 1024:
                            print("DROP", trial, sent, flush=True)
                            break
                        peer.sendall(data)
                    else:
                        client.sendall(data)
                # Only the threshold break exits the forwarding loop. Normal
                # iterations keep forwarding both directions of this connection.
                else:
                    continue
                break
