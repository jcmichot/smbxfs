# SPDX-License-Identifier: BSD-2-Clause
"""Local QEMU test relay. Drop only the second established pool member."""
import asyncio
import sys

async def main(port, after_bytes=0):
    accepted = 0

    async def client(reader, writer):
        nonlocal accepted
        accepted += 1
        member = accepted
        peer, remote = await asyncio.open_connection("127.0.0.1", port)
        print("connected", member, flush=True)

        async def copy(source, destination, outgoing):
            received = 0
            try:
                while data := await source.read(65536):
                    # The client establishes its sessions sequentially. Once
                    # the fourth is open, member two has completed TREE_CONNECT.
                    # Optionally wait for a data transfer on session two.
                    if not outgoing:
                        received += len(data)
                    trigger = (received >= after_bytes if after_bytes
                               else outgoing and accepted >= 4)
                    if member == 2 and trigger:
                        print("drop", member, flush=True)
                        writer.transport.abort()
                        remote.transport.abort()
                        return
                    destination.write(data)
                    await destination.drain()
            finally:
                destination.close()

        await asyncio.gather(copy(reader, remote, True),
                             copy(peer, writer, False), return_exceptions=True)

    server = await asyncio.start_server(client, "127.0.0.1", port + 1)
    async with server:
        await server.serve_forever()

if __name__ == "__main__":
    asyncio.run(main(*map(int, sys.argv[1:])))
