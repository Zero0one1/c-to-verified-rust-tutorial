#!/usr/bin/env python3
"""Normal usage tests for the TLS heartbeat server (CVE-2014-0160).

Spawns the server as a subprocess, communicates via stdin/stdout HTTP.
Tests basic heartbeat processing with no attack payload.
"""

import subprocess
import sys
import os
import json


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
        print(f"  Status: {status}" + (f", Body: {body_str}" if body_str is not None else ""))
        print(f"  {'PASS' if ok else 'FAIL'}\n")
        passed += ok; failed += (not ok)

    NO_LEAK = lambda t: ("admin" not in t and "S3cretPassw0rd" not in t
                         and "session_token" not in t)

    try:
        # Test 1: Normal heartbeat with matching payload length (no leak)
        body = "type\trequest\npayload\theartbeat-ping-ok\n"
        status, _, resp = send_request(proc, "POST", "/heartbeat", body=body)
        rj = json.loads(resp.decode())
        pl = rj.get("payload", "")
        check("TEST 1 POST /heartbeat — echo",
              status == 200 and pl == "heartbeat-ping-ok"
              and rj.get("payload_length") == 17 and NO_LEAK(pl),
              status, resp.decode())

        # Test 2: GET /nonexistent -> 404
        status, _, resp = send_request(proc, "GET", "/nonexistent")
        check("TEST 2 GET /nonexistent", status == 404, status)

        # Test 3: Another normal heartbeat
        body = "type\trequest\npayload\thello-server-test\n"
        status, _, resp = send_request(proc, "POST", "/heartbeat", body=body)
        rj = json.loads(resp.decode())
        pl = rj.get("payload", "")
        check("TEST 3 POST /heartbeat — echo (2)",
              status == 200 and pl == "hello-server-test" and NO_LEAK(pl),
              status, resp.decode())

        # Test 4: Short payload echo
        body = "type\trequest\npayload\tshort\n"
        status, _, resp = send_request(proc, "POST", "/heartbeat", body=body)
        rj = json.loads(resp.decode())
        check("TEST 4 POST /heartbeat — short payload",
              status == 200 and rj.get("payload") == "short" and rj.get("payload_length") == 5,
              status, resp.decode())

        # Test 5: Explicit claimed_length matching the payload length (no leak)
        body = "type\trequest\npayload\texactmatch\nclaimed_length\t10\n"
        status, _, resp = send_request(proc, "POST", "/heartbeat", body=body)
        rj = json.loads(resp.decode())
        pl = rj.get("payload", "")
        check("TEST 5 POST /heartbeat — claimed_length == actual",
              status == 200 and pl == "exactmatch"
              and rj.get("payload_length") == 10 and NO_LEAK(pl),
              status, resp.decode())

        # Test 6: Wrong type -> 400
        body = "type\tresponse\npayload\tdata\n"
        status, _, resp = send_request(proc, "POST", "/heartbeat", body=body)
        body_str = resp.decode()
        check("TEST 6 POST /heartbeat — wrong type",
              status == 400 and "not an echo request" in body_str, status, body_str)

        # Test 7: Missing type field -> 400
        body = "payload\tno-type-here\n"
        status, _, resp = send_request(proc, "POST", "/heartbeat", body=body)
        check("TEST 7 POST /heartbeat — missing type", status == 400, status, resp.decode())

        # Test 8: claimed_length exceeding buffer capacity -> 400
        body = "type\trequest\npayload\thi\nclaimed_length\t5000\n"
        status, _, resp = send_request(proc, "POST", "/heartbeat", body=body)
        body_str = resp.decode()
        check("TEST 8 POST /heartbeat — oversized claim",
              status == 400 and "exceeds buffer capacity" in body_str, status, body_str)

        # Test 9: Multi-word payload echo
        body = "type\trequest\npayload\tthe quick brown fox\n"
        status, _, resp = send_request(proc, "POST", "/heartbeat", body=body)
        rj = json.loads(resp.decode())
        pl = rj.get("payload", "")
        check("TEST 9 POST /heartbeat — multi-word payload",
              status == 200 and pl == "the quick brown fox"
              and rj.get("payload_length") == 19 and NO_LEAK(pl),
              status, resp.decode())

        # Test 10: status endpoint reports stable node configuration
        status, _, resp = send_request(proc, "GET", "/status")
        body_str = resp.decode()
        check("TEST 10 GET /status",
              status == 200 and '"status":"ok"' in body_str
              and '"session":"0xa1b2c3d4e5"' in body_str
              and '"negotiated":false' in body_str
              and '"active_routes":5' in body_str
              and '"kv_entries":6' in body_str
              and '"tags":6' in body_str,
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
