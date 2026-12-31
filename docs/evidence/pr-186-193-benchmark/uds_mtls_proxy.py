#!/usr/bin/env python3
"""Forward a local Unix socket to the mTLS native API of tachyk serve.

The node agent speaks plaintext to the native API. With --rbac the Unix socket
subject 'local-uds' is not authorized, and the agent has no TLS client, so this
loopback-only proxy presents the admin client certificate on the agent's behalf.
"""
import asyncio, os, ssl, sys

sock_path, host, port, pki = sys.argv[1], sys.argv[2], int(sys.argv[3]), sys.argv[4]
ctx = ssl.create_default_context(cafile=pki + "/ca.crt")
ctx.load_cert_chain(pki + "/admin.crt", pki + "/admin.key")
if hasattr(ssl, "VERIFY_X509_STRICT"):
    ctx.verify_flags &= ~ssl.VERIFY_X509_STRICT

async def pipe(reader, writer):
    try:
        while True:
            data = await reader.read(65536)
            if not data:
                break
            writer.write(data)
            await writer.drain()
    except Exception:
        pass
    finally:
        try:
            writer.close()
        except Exception:
            pass

async def handle(ureader, uwriter):
    try:
        treader, twriter = await asyncio.open_connection(host, port, ssl=ctx, server_hostname="localhost")
    except Exception as e:
        print("proxy connect failed:", e, file=sys.stderr, flush=True)
        uwriter.close()
        return
    await asyncio.gather(pipe(ureader, twriter), pipe(treader, uwriter))

async def main():
    if os.path.exists(sock_path):
        os.unlink(sock_path)
    server = await asyncio.start_unix_server(handle, path=sock_path)
    os.chmod(sock_path, 0o600)
    async with server:
        await server.serve_forever()

asyncio.run(main())
