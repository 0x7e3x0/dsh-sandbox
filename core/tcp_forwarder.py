#!/usr/bin/env python3
"""Minimal zero-dependency asyncio TCP forwarder for --internal Docker sandboxes."""
import asyncio
import signal
import sys


async def pipe(reader: asyncio.StreamReader, writer: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass


async def handle_client(
    client_reader: asyncio.StreamReader,
    client_writer: asyncio.StreamWriter,
    target_host: str,
    target_port: int,
) -> None:
    try:
        upstream_reader, upstream_writer = await asyncio.open_connection(target_host, target_port)
    except OSError:
        client_writer.close()
        return

    t1 = asyncio.create_task(pipe(client_reader, upstream_writer))
    t2 = asyncio.create_task(pipe(upstream_reader, client_writer))
    await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
    for t in (t1, t2):
        if not t.done():
            t.cancel()


async def main() -> None:
    if len(sys.argv) != 5:
        sys.stderr.write("Usage: tcp_forwarder.py <listen_host> <listen_port> <target_host> <target_port>\n")
        sys.exit(2)

    listen_host = sys.argv[1]
    listen_port = int(sys.argv[2])
    target_host = sys.argv[3]
    target_port = int(sys.argv[4])

    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, target_host, target_port),
        host=listen_host,
        port=listen_port,
        reuse_address=True,
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    async with server:
        await stop_event.wait()


if __name__ == "__main__":
    asyncio.run(main())
