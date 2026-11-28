#!/usr/bin/env python3
"""Race check: CLIENTS connections x INCS increments (delta=1) on one item must give exactly CLIENTS*INCS.

usage: scripts/httpd_race.py [--port 8080] [--clients 1000] [--incs 100] [--host 127.0.0.1]
Start the server first: ./build/server --port 8080 --threads 8
"""
import argparse
import asyncio
import json
import sys
import time


async def call(reader, writer, method, path, body=b""):
    writer.write(f"{method} {path} HTTP/1.1\r\nHost: x\r\nContent-Length: {len(body)}\r\n\r\n".encode() + body)
    await writer.drain()
    head = await reader.readuntil(b"\r\n\r\n")
    status = int(head.split(b" ", 2)[1])
    length = 0
    for line in head.split(b"\r\n"):
        if line.lower().startswith(b"content-length:"):
            length = int(line.split(b":")[1])
    data = await reader.readexactly(length) if length else b""
    return status, data


async def client(host, port, path, incs, sem, errors):
    async with sem:
        reader, writer = await asyncio.open_connection(host, port)
    for _ in range(incs):
        status, _ = await call(reader, writer, "POST", path)
        if status != 200:
            errors.append(status)
    writer.close()


async def main():
    ap = argparse.ArgumentParser()
    ap.add_argument("--host", default="127.0.0.1")
    ap.add_argument("--port", type=int, default=8080)
    ap.add_argument("--clients", type=int, default=1000)
    ap.add_argument("--incs", type=int, default=100)
    a = ap.parse_args()
    reader, writer = await asyncio.open_connection(a.host, a.port)
    status, data = await call(reader, writer, "POST", "/items", b'{"name":"race"}')
    assert status == 201, status
    item_id = json.loads(data)["id"]
    path = f"/items/{item_id}/increment"
    errors = []
    sem = asyncio.Semaphore(a.clients)
    t0 = time.time()
    await asyncio.gather(*(client(a.host, a.port, path, a.incs, sem, errors) for _ in range(a.clients)))
    dt = time.time() - t0
    status, data = await call(reader, writer, "GET", f"/items/{item_id}")
    item = json.loads(data)
    expected = a.clients * a.incs
    print(f"value={item['value']} expected={expected} version={item['version']} errors={len(errors)} time={dt:.1f}s")
    writer.close()
    ok = item["value"] == expected and not errors
    print("OK" if ok else "FAIL")
    return 0 if ok else 1


sys.exit(asyncio.run(main()))
