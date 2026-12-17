"""Adapter for the Python bindings of mitmproxy_rs. No TLS inspection."""
import asyncio
import ipaddress
import struct
import sys
import mitmproxy_rs as rs
import mitmproxy_windows


async def pump(reader, writer, udp):
    while True:
        chunk = await asyncio.wait_for(reader.read(65536), 60 if udp else None)
        if not chunk:
            if not udp:
                writer.write_eof()
            return
        writer.write(chunk)
        await writer.drain()


async def main():
    port, key = sys.stdin.readline().split()
    key = bytes.fromhex(key)

    async def handle(stream):
        writer = None
        try:
            host, target = stream.get_extra_info("original_dst") or stream.get_extra_info("sockname")
            udp = stream.get_extra_info("transport_protocol") == "udp"
            if udp:
                reader = writer = await rs.udp.open_udp_connection(host, target)
            else:
                ip = ipaddress.ip_address(host)
                pid = stream.get_extra_info("pid") or 0
                reader, writer = await asyncio.wait_for(
                    asyncio.open_connection("127.0.0.1", int(port)), 5)
                writer.write(key + struct.pack("!IB", pid, ip.version)
                             + ip.packed + struct.pack("!H", target))
                await writer.drain()
            async with asyncio.TaskGroup() as group:
                group.create_task(pump(stream, writer, udp))
                group.create_task(pump(reader, stream, udp))
        except Exception as error:
            print(repr(error), file=sys.stderr)
        finally:
            stream.close()
            if writer is not None:
                writer.close()

    server = await rs.local.start_local_redirector(handle, handle)
    try:
        print("!", end="", flush=True)
        while line := await asyncio.to_thread(sys.stdin.readline):
            server.set_intercept(line.strip())
    finally:
        server.close()
        await server.wait_closed()


if __name__ == "__main__":
    if "--check" in sys.argv:
        exe = mitmproxy_windows.executable_path()
        for path in [exe, exe.parent / "WinDivert.dll", exe.parent / "WinDivert64.sys"]:
            if not path.is_file():
                raise FileNotFoundError(path)
        print(rs.local.LocalRedirector.describe_spec("100,200"))
    else:
        asyncio.run(main())

