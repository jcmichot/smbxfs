# SPDX-License-Identifier: BSD-2-Clause
"""Loopback-only test relay for tests/muxfault.c in a disposable Samba VM.

The first port is the isolated server. The next two ports receive SMB traffic
and a one-byte test handshake respectively. Keep the listener alive so a new
connection can demonstrate recovery after a single interrupted transfer.
"""

import argparse
import asyncio


async def run_relay(backend_port):
    armed = False

    async def arm(_reader, control):
        nonlocal armed
        # The guest releases all four writers only after this acknowledgement.
        armed = True
        control.write(b"1")
        await control.drain()
        control.close()

    async def route(client, to_client):
        server, to_server = await asyncio.open_connection("127.0.0.1", backend_port)

        async def forward(source, destination, outgoing):
            nonlocal armed
            try:
                while data := await source.read(65536):
                    # Only interrupt the next large outgoing chunk. Keep the
                    # reconnect and all subsequent traffic on the normal path.
                    if outgoing and armed and len(data) >= 1024:
                        armed = False
                        print("Injected a single interruption", flush=True)
                        to_client.transport.abort()
                        to_server.transport.abort()
                        return
                    destination.write(data)
                    await destination.drain()
            except ConnectionError:
                # The other direction can still be draining during the cut.
                pass
            finally:
                destination.close()

        await asyncio.gather(
            forward(client, to_server, True),
            forward(server, to_client, False),
        )

    proxy = await asyncio.start_server(route, "127.0.0.1", backend_port + 1)
    control = await asyncio.start_server(arm, "127.0.0.1", backend_port + 2)
    async with proxy, control:
        await asyncio.gather(proxy.serve_forever(), control.serve_forever())


if __name__ == "__main__":
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("backend_port", type=int)
    args = parser.parse_args()
    if not 1 <= args.backend_port <= 65533:
        parser.error("backend port must be in the range 1..65533")
    try:
        asyncio.run(run_relay(args.backend_port))
    except KeyboardInterrupt:
        pass
