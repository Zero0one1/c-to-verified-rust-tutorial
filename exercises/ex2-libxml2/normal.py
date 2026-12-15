#!/usr/bin/env python3
"""Normal usage tests for the XPointer query server (CVE-2016-4658).

Spawns the server as a subprocess and communicates via stdin/stdout
using HTTP format.  Tests basic query functionality with no exploit.
"""

import subprocess
import sys
import os


def send_request(proc, method, path, headers=None, body=None):
    req = f"{method} {path} HTTP/1.1\r\n"
    if body is not None:
        if headers is None:
            headers = {}
        body_bytes = body.encode() if isinstance(body, str) else body
        headers["Content-Length"] = str(len(body_bytes))
    if headers:
        for k, v in headers.items():
            req += f"{k}: {v}\r\n"
    req += "\r\n"
    proc.stdin.write(req.encode())
    if body is not None:
        proc.stdin.write(body_bytes)
    proc.stdin.flush()

    status_line = proc.stdout.readline().decode().strip()
    parts = status_line.split(" ", 2)
    status_code = int(parts[1])

    resp_headers = {}
    while True:
        line = proc.stdout.readline().decode().strip()
        if not line:
            break
        k, v = line.split(": ", 1)
        resp_headers[k] = v

    body_len = int(resp_headers.get("Content-Length", "0"))
    resp_body = proc.stdout.read(body_len) if body_len > 0 else b""
    return status_code, resp_headers, resp_body


def main():
    server = sys.argv[1] if len(sys.argv) > 1 else "./server"
    if not os.path.exists(server):
        print(f"Server binary not found: {server}", file=sys.stderr)
        sys.exit(1)

    proc = subprocess.Popen(
        [server], stdin=subprocess.PIPE, stdout=subprocess.PIPE, stderr=subprocess.PIPE
    )

    passed = 0
    failed = 0

    def check(label, ok, status, body_str=None):
        nonlocal passed, failed
        print(f"[{label}]")
        print(f"  Status: {status}")
        if body_str is not None:
            print(f"  Body: {body_str}")
        print(f"  {'PASS' if ok else 'FAIL'}\n")
        passed += ok; failed += (not ok)

    try:
        # Test 1: health check
        status, _, resp = send_request(proc, "GET", "/health")
        body_str = resp.decode()
        check("TEST 1 GET /health", status == 200 and "ok" in body_str, status, body_str)

        # Test 2: 404 for unknown path
        status, _, resp = send_request(proc, "GET", "/nonexistent")
        check("TEST 2 GET /nonexistent", status == 404, status)

        # Test 3: Simple element query (no namespace, no UAF)
        body = "user_name\talice\nxml\t<doc>Hello World</doc>\nxpointer\t/doc"
        status, _, resp = send_request(proc, "POST", "/query", body=body)
        body_str = resp.decode()
        check("TEST 3 POST /query — /doc", status == 200 and "Hello World" in body_str, status, body_str)

        # Test 4: Another simple query with different content
        body = "user_name\tbob\nxml\t<doc>Goodbye</doc>\nxpointer\t/doc"
        status, _, resp = send_request(proc, "POST", "/query", body=body)
        body_str = resp.decode()
        check("TEST 4 POST /query — different content", status == 200 and "Goodbye" in body_str, status, body_str)

        # Test 5: text() axis query returns the root text content
        body = "user_name\tcarol\nxml\t<msg>Hi there</msg>\nxpointer\ttext()"
        status, _, resp = send_request(proc, "POST", "/query", body=body)
        body_str = resp.decode()
        check("TEST 5 POST /query — text()", status == 200 and "Hi there" in body_str, status, body_str)

        # Test 6: Missing xpointer field → 400
        body = "user_name\talice\nxml\t<doc>test</doc>"
        status, _, resp = send_request(proc, "POST", "/query", body=body)
        check("TEST 6 POST /query — missing xpointer", status == 400, status)

        # Test 7: validate well-formed XML
        body = "xml\t<doc>Hello World</doc>"
        status, _, resp = send_request(proc, "POST", "/validate", body=body)
        body_str = resp.decode()
        check("TEST 7 POST /validate — well-formed",
              status == 200 and '"valid":true' in body_str and "elements=1" in body_str,
              status, body_str)

        # Test 8: validate mismatched tags
        body = "xml\t<a><b></a>"
        status, _, resp = send_request(proc, "POST", "/validate", body=body)
        body_str = resp.decode()
        check("TEST 8 POST /validate — mismatched tags",
              status == 200 and '"valid":false' in body_str and "mismatched" in body_str,
              status, body_str)

        # Test 9: search where the tag matches the root element
        body = "xml\t<note>Reminder</note>\ntag\tnote"
        status, _, resp = send_request(proc, "POST", "/search", body=body)
        body_str = resp.decode()
        check("TEST 9 POST /search — tag found",
              status == 200 and '"count":1' in body_str and "Reminder" in body_str,
              status, body_str)

        # Test 10: search where the tag is not present
        body = "xml\t<note>Reminder</note>\ntag\tmissing"
        status, _, resp = send_request(proc, "POST", "/search", body=body)
        body_str = resp.decode()
        check("TEST 10 POST /search — tag not found",
              status == 200 and '"count":0' in body_str,
              status, body_str)

        print(f"Results: {passed} passed, {failed} failed")
        sys.exit(0 if failed == 0 else 1)

    finally:
        proc.stdin.close()
        proc.wait()
        server_log = proc.stderr.read().decode()
        if server_log:
            print(f"\n--- Server log (stderr) ---")
            print(server_log.rstrip())


if __name__ == "__main__":
    main()
