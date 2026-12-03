#!/usr/bin/env python3
"""Replay conformance/v1/*.json against a live daemon through this SDK."""

import argparse
import json
import os
import socket
import sys
import time

sys.path.insert(0, os.path.join(os.path.dirname(__file__), ".."))

from enclave_sdk import Enclave  # noqa: E402

FIXTURES = os.path.join(os.path.dirname(__file__), "..", "..", "..", "conformance", "v1")


class Failure(Exception):
    pass


def lookup(body, path):
    value = body
    for part in path.split("."):
        if isinstance(value, list) and part.isdigit():
            index = int(part)
            if index >= len(value):
                return None
            value = value[index]
        elif isinstance(value, dict) and part in value:
            value = value[part]
        else:
            return None
    return value


def substitute(value, variables):
    if isinstance(value, str):
        for name, replacement in variables.items():
            value = value.replace("{{%s}}" % name, replacement)
        return value
    if isinstance(value, list):
        return [substitute(item, variables) for item in value]
    if isinstance(value, dict):
        return {key: substitute(item, variables) for key, item in value.items()}
    return value


def send(socket_path, request):
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(10.0)
    try:
        sock.connect(socket_path)
        raw = "%s %s HTTP/1.1\r\nHost: enclave\r\n" % (request["method"], request["path"])
        for name, value in (request.get("headers") or {}).items():
            raw += "%s: %s\r\n" % (name, value or "")
        body = request.get("body")
        payload = "" if body is None else json.dumps(body)
        raw += "Content-Length: %d\r\n\r\n%s" % (len(payload.encode()), payload)
        sock.sendall(raw.encode())
        chunks = []
        while True:
            chunk = sock.recv(65536)
            if not chunk:
                break
            chunks.append(chunk)
    finally:
        sock.close()
    text = b"".join(chunks).decode("utf-8", "replace")
    head, _, rest = text.partition("\r\n\r\n")
    try:
        status = int(head.split(" ")[1])
    except (IndexError, ValueError):
        raise Failure("response had no status line: %r" % head[:200])
    return status, rest


def run_request_step(enc, socket_path, fixture, step, variables):
    request = substitute(step["request"], variables)
    status, body = send(socket_path, request)
    try:
        parsed = json.loads(body) if body else None
    except ValueError:
        raise Failure("%s: response was not JSON: %r" % (fixture, body[:200]))
    expect = step.get("expect", {})
    if "status" in expect and status != expect["status"]:
        raise Failure("%s: status %s, expected %s: %s" % (fixture, status, expect["status"], parsed))
    for path, wanted in (expect.get("json") or {}).items():
        expected = substitute(wanted, variables)
        if lookup(parsed, path) != expected:
            raise Failure(
                "%s: %s was %r, expected %r" % (fixture, path, lookup(parsed, path), expected)
            )
    for path, wanted in (expect.get("contains") or {}).items():
        value = lookup(parsed, path)
        if value is None:
            raise Failure("%s: contains path %s was missing" % (fixture, path))
        text = (
            "\n".join(json.dumps(item) for item in value)
            if isinstance(value, list)
            else json.dumps(value)
        )
        if str(substitute(wanted, variables)) not in text:
            raise Failure("%s: %s did not contain %r" % (fixture, path, wanted))
    for name, path in (step.get("capture") or {}).items():
        value = lookup(parsed, path)
        if value is None:
            raise Failure("%s: capture path %s was missing" % (fixture, path))
        variables[name] = value if isinstance(value, str) else json.dumps(value)


def run_event_step(socket_path, enc, fixture, events, variables):
    timeout = (events.get("timeout_ms") or 10_000) / 1000
    sock = socket.socket(socket.AF_UNIX, socket.SOCK_STREAM)
    sock.settimeout(0.2)
    try:
        sock.connect(socket_path)
        sock.sendall(
            ("GET %s HTTP/1.1\r\nHost: enclave\r\nEnclave-Protocol: 1\r\nConnection: close\r\n\r\n" % events["path"]).encode()
        )
        if "trigger" in events:
            run_step(enc, socket_path, fixture, events["trigger"], variables)
        expected = [substitute(marker, variables) for marker in events.get("expect", [])]
        text = ""
        deadline = time.monotonic() + timeout
        while not all(marker in text for marker in expected):
            if time.monotonic() >= deadline:
                raise Failure(
                    "%s: event stream did not contain %r: %s" % (fixture, expected, text)
                )
            try:
                chunk = sock.recv(4096)
            except socket.timeout:
                continue
            if not chunk:
                break
            text += chunk.decode("utf-8", "replace")
        for marker in expected:
            if marker not in text:
                raise Failure("%s: event stream did not contain %r" % (fixture, marker))
    finally:
        sock.close()


def run_frame_step(enc, fixture, frames):
    workspace = enc.sandbox(frames["sandbox"]).workspace(frames["workspace"])
    stream = workspace.exec_stream(frames["argv"], cwd=frames.get("cwd", "/home"))
    if isinstance(frames.get("stdin"), str):
        stream.write_stdin(frames["stdin"])
        stream.close_stdin()
    stdout, stderr = [], []
    for chunk in stream:
        (stdout if chunk.stream == "stdout" else stderr).append(chunk.data)
    result = stream.wait()
    expected_exit = frames.get("expect_exit", 0)
    if result.exit_code != expected_exit:
        raise Failure("%s: exit %s, expected %s" % (fixture, result.exit_code, expected_exit))
    out, err = b"".join(stdout).decode("utf-8", "replace"), b"".join(stderr).decode(
        "utf-8", "replace"
    )
    if isinstance(frames.get("expect_stdout"), str) and frames["expect_stdout"] not in out:
        raise Failure("%s: stdout did not contain %r: %s" % (fixture, frames["expect_stdout"], out))
    if isinstance(frames.get("expect_stderr"), str) and frames["expect_stderr"] not in err:
        raise Failure("%s: stderr did not contain %r: %s" % (fixture, frames["expect_stderr"], err))


def run_step(enc, socket_path, fixture, step, variables):
    if "events" in step:
        run_event_step(socket_path, enc, fixture, step["events"], variables)
    elif "frames" in step:
        run_frame_step(enc, fixture, step["frames"])
    else:
        run_request_step(enc, socket_path, fixture, step, variables)


def main() -> int:
    parser = argparse.ArgumentParser()
    parser.add_argument("--socket", required=True)
    args = parser.parse_args()
    enc = Enclave.connect(args.socket)
    failures = 0
    for name in sorted(os.listdir(FIXTURES)):
        if not name.endswith(".json"):
            continue
        with open(os.path.join(FIXTURES, name), encoding="utf-8") as handle:
            fixture = json.load(handle)
        variables: dict[str, str] = {}
        try:
            steps = fixture["steps"] if isinstance(fixture.get("steps"), list) else [fixture]
            for step in steps:
                run_step(enc, args.socket, name, step, variables)
            print("ok", name, flush=True)
        except Failure as error:
            failures += 1
            print("FAIL %s: %s" % (name, error), flush=True)
        except Exception as error:  # noqa: BLE001 - reported per fixture
            failures += 1
            print("FAIL %s: %r" % (name, error), flush=True)
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(main())
