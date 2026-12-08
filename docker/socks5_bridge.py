#!/usr/bin/env python3
"""
socks5_bridge.py - Minimal zero-dependency HTTP-to-SOCKS5 proxy bridge.

Allows mitmproxy (which only accepts http:// upstream proxies) to chain
transparently through a socks5:// or socks5h:// upstream proxy (with optional
username:password authentication, RFC 1928 / RFC 1929).
"""

from __future__ import annotations

import asyncio
import signal
import struct
import sys
from urllib.parse import urlsplit


async def open_socks5(
    socks_host: str,
    socks_port: int,
    target_host: str,
    target_port: int,
    username: str | None = None,
    password: str | None = None,
) -> tuple[asyncio.StreamReader, asyncio.StreamWriter]:
    reader, writer = await asyncio.open_connection(socks_host, socks_port)
    try:
        # 1. Greeting
        if username is not None:
            writer.write(b"\x05\x02\x00\x02")
        else:
            writer.write(b"\x05\x01\x00")
        await writer.drain()
        resp = await reader.readexactly(2)
        if resp[0] != 5 or resp[1] == 0xFF:
            raise OSError(f"SOCKS5 handshake rejected: {resp!r}")

        # 2. Username/password auth (RFC 1929) if chosen
        if resp[1] == 0x02:
            u = (username or "").encode("utf-8")
            p = (password or "").encode("utf-8")
            writer.write(b"\x01" + bytes([len(u)]) + u + bytes([len(p)]) + p)
            await writer.drain()
            aresp = await reader.readexactly(2)
            if aresp[1] != 0:
                raise OSError("SOCKS5 authentication failed")

        # 3. CONNECT request using domain name (ATYP=0x03 -> remote DNS / socks5h)
        h_bytes = target_host.encode("utf-8")
        req = b"\x05\x01\x00\x03" + bytes([len(h_bytes)]) + h_bytes + struct.pack("!H", target_port)
        writer.write(req)
        await writer.drain()

        head = await reader.readexactly(4)
        if head[0] != 5 or head[1] != 0:
            raise OSError(f"SOCKS5 CONNECT failed (rep={head[1]})")
        atyp = head[3]
        if atyp == 1:
            await reader.readexactly(4 + 2)
        elif atyp == 3:
            alen = (await reader.readexactly(1))[0]
            await reader.readexactly(alen + 2)
        elif atyp == 4:
            await reader.readexactly(16 + 2)
        else:
            raise OSError(f"Unsupported SOCKS5 ATYP={atyp}")

        return reader, writer
    except Exception:
        writer.close()
        raise


async def pipe(src: asyncio.StreamReader, dst: asyncio.StreamWriter) -> None:
    try:
        while True:
            data = await src.read(65536)
            if not data:
                break
            dst.write(data)
            await dst.drain()
    except (ConnectionResetError, BrokenPipeError, asyncio.CancelledError, OSError):
        pass
    finally:
        try:
            dst.close()
        except Exception:
            pass


async def handle_client(
    client_r: asyncio.StreamReader,
    client_w: asyncio.StreamWriter,
    socks_host: str,
    socks_port: int,
    username: str | None,
    password: str | None,
) -> None:
    try:
        raw_head = await client_r.readuntil(b"\r\n\r\n")
    except Exception:
        client_w.close()
        return

    lines = raw_head.decode("latin-1", errors="ignore").split("\r\n")
    if not lines or not lines[0]:
        client_w.close()
        return

    parts = lines[0].split(" ")
    if len(parts) < 3:
        client_w.close()
        return
    method, target, version = parts[0].upper(), parts[1], parts[2]

    if method == "CONNECT":
        if target.startswith("["):
            host, _, port_s = target[1:].partition("]:")
        else:
            host, _, port_s = target.rpartition(":")
        port = int(port_s) if port_s.isdigit() else 443
        try:
            up_r, up_w = await open_socks5(socks_host, socks_port, host, port, username, password)
        except Exception:
            client_w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await client_w.drain()
            client_w.close()
            return
        client_w.write(b"HTTP/1.1 200 Connection Established\r\n\r\n")
        await client_w.drain()
    else:
        parsed = urlsplit(target)
        host = parsed.hostname or ""
        port = parsed.port or (443 if parsed.scheme == "https" else 80)
        if not host:
            for hline in lines[1:]:
                if hline.lower().startswith("host:"):
                    hv = hline.split(":", 1)[1].strip()
                    host, _, p = hv.rpartition(":")
                    if not host:
                        host, p = hv, ""
                    if p.isdigit():
                        port = int(p)
                    break
        if not host:
            client_w.close()
            return
        path = parsed.path or "/"
        if parsed.query:
            path += "?" + parsed.query
        rebuilt = f"{method} {path} {version}\r\n" + "\r\n".join(lines[1:])
        try:
            up_r, up_w = await open_socks5(socks_host, socks_port, host, port, username, password)
        except Exception:
            client_w.write(b"HTTP/1.1 502 Bad Gateway\r\nContent-Length: 0\r\n\r\n")
            await client_w.drain()
            client_w.close()
            return
        up_w.write(rebuilt.encode("latin-1"))
        await up_w.drain()

    t1 = asyncio.create_task(pipe(client_r, up_w))
    t2 = asyncio.create_task(pipe(up_r, client_w))
    await asyncio.wait({t1, t2}, return_when=asyncio.FIRST_COMPLETED)
    for t in (t1, t2):
        if not t.done():
            t.cancel()


async def main() -> None:
    if len(sys.argv) != 4:
        sys.stderr.write("Usage: socks5_bridge.py <listen_host> <listen_port> <socks5://[user:pass@]host:port>\n")
        sys.exit(2)

    listen_host = sys.argv[1]
    listen_port = int(sys.argv[2])
    parsed = urlsplit(sys.argv[3])
    socks_host = parsed.hostname or "127.0.0.1"
    socks_port = parsed.port or 1080
    username = parsed.username
    password = parsed.password

    server = await asyncio.start_server(
        lambda r, w: handle_client(r, w, socks_host, socks_port, username, password),
        host=listen_host,
        port=listen_port,
        reuse_address=True,
    )

    stop_event = asyncio.Event()
    loop = asyncio.get_running_loop()
    for sig in (signal.SIGINT, signal.SIGTERM):
        loop.add_signal_handler(sig, stop_event.set)

    sys.stderr.write(f"[dsh-socks5-bridge] {listen_host}:{listen_port} -> socks5://{socks_host}:{socks_port}\n")
    sys.stderr.flush()
    async with server:
        await stop_event.wait()


if __name__ == "__main__":
    asyncio.run(main())
