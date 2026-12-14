#!/usr/bin/env python3
"""Host-side credential-injecting Responses API proxy for isolated reviews.

The Codex CLI runs inside the reviewer sandbox with only a dummy API-key value.
This proxy runs outside the sandbox, reads the real Codex auth file on the host,
and forwards only POST /v1/responses to the configured upstream with the real
Authorization/account headers attached. It never exposes or prints the token.

Run by the launcher; standalone invocation is useful for offline tests.
"""

from __future__ import annotations

import argparse
import http.client
import http.server
import json
import os
import ssl
import sys
import urllib.parse


def load_auth(path: str) -> tuple[str, str]:
    with open(path, "r", encoding="utf-8") as handle:
        data = json.load(handle)
    tokens = data.get("tokens") or {}
    token = tokens.get("access_token") or data.get("OPENAI_API_KEY") or ""
    account = tokens.get("account_id") or ""
    if not isinstance(token, str) or not token:
        raise ValueError("auth file has no usable access token")
    if not isinstance(account, str):
        account = ""
    return token, account


ALLOWED_UPSTREAM_HOSTS = {"chatgpt.com"}
ALLOWED_UPSTREAM_PATH = "/backend-api/codex/responses"


def validate_upstream(url: str) -> urllib.parse.SplitResult:
    parsed = urllib.parse.urlsplit(url)
    if parsed.scheme != "https":
        raise ValueError("upstream must use https")
    if parsed.username or parsed.password:
        raise ValueError("upstream must not include userinfo")
    if parsed.hostname not in ALLOWED_UPSTREAM_HOSTS:
        raise ValueError("upstream host is not allowlisted")
    if parsed.port not in (None, 443):
        raise ValueError("upstream port is not allowlisted")
    if parsed.path != ALLOWED_UPSTREAM_PATH or parsed.query or parsed.fragment:
        raise ValueError("upstream path is not allowlisted")
    return parsed


def make_handler(token: str, account: str, upstream: str, capability: str):
    parsed = validate_upstream(upstream)
    if not capability:
        raise ValueError("capability token is required")

    host = parsed.hostname or ""
    port = parsed.port

    class Handler(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def log_message(self, format: str, *args: object) -> None:
            # Log only the non-sensitive request line/status already formatted.
            sys.stderr.write("proxy: " + format % args + "\n")

        def _reply(self, code: int, body: bytes, content_type: str) -> None:
            self.send_response(code)
            self.send_header("Content-Type", content_type)
            self.send_header("Content-Length", str(len(body)))
            self.end_headers()
            self.wfile.write(body)

        def _is_allowed_path(self) -> bool:
            return self.path.rstrip("/") == "/v1/responses"

        def do_GET(self) -> None:  # noqa: N802
            self._reply(403, b"forbidden\n", "text/plain")

        def _authorized(self) -> bool:
            incoming = self.headers.get("Authorization", "")
            return incoming == "Bearer " + capability

        def do_POST(self) -> None:  # noqa: N802
            if not self._is_allowed_path():
                self._reply(403, b"forbidden\n", "text/plain")
                return
            if not self._authorized():
                self._reply(403, b"forbidden\n", "text/plain")
                return
            length = int(self.headers.get("Content-Length", "0") or "0")
            body = self.rfile.read(length)
            headers: dict[str, str] = {}
            for key, value in self.headers.items():
                if key.lower() in {
                    "authorization",
                    "host",
                    "content-length",
                    "connection",
                    "accept-encoding",
                }:
                    continue
                headers[key] = value
            headers["Authorization"] = "Bearer " + token
            if account:
                headers["chatgpt-account-id"] = account
            headers.setdefault("originator", "codex_cli_rs")
            headers["Host"] = parsed.netloc

            conn: http.client.HTTPSConnection = http.client.HTTPSConnection(
                host, port, timeout=300, context=ssl.create_default_context()
            )
            try:
                path = parsed.path or "/"
                if parsed.query:
                    path += "?" + parsed.query
                conn.request("POST", path, body=body, headers=headers)
                response = conn.getresponse()
                data = response.read()
                content_type = response.getheader("Content-Type", "text/event-stream")
                self.send_response(response.status)
                self.send_header("Content-Type", content_type)
                self.send_header("Content-Length", str(len(data)))
                self.end_headers()
                self.wfile.write(data)
            except Exception:
                self._reply(502, b'{"error":"upstream proxy failure"}\n', "application/json")
            finally:
                conn.close()

    return Handler


def main() -> int:
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument("--auth-file", required=True)
    parser.add_argument("--server-info", required=True)
    parser.add_argument(
        "--upstream-url",
        default="https://chatgpt.com/backend-api/codex/responses",
    )
    parser.add_argument("--port", type=int, default=0)
    parser.add_argument("--unix-socket", default="")
    parser.add_argument("--capability", required=True)
    args = parser.parse_args()

    try:
        # Validate the destination before reading any credential material.
        validate_upstream(args.upstream_url)
        token, account = load_auth(args.auth_file)
        handler = make_handler(token, account, args.upstream_url, args.capability)
        if args.unix_socket:
            if os.path.exists(args.unix_socket):
                os.unlink(args.unix_socket)
            import socketserver

            class UnixHTTPServer(socketserver.ThreadingMixIn, socketserver.UnixStreamServer):
                daemon_threads = True

            server = UnixHTTPServer(args.unix_socket, handler)
            info = {"socket": args.unix_socket, "pid": os.getpid()}
        else:
            server = http.server.ThreadingHTTPServer(("127.0.0.1", args.port), handler)
            info = {"port": server.server_address[1], "pid": os.getpid()}
    except Exception as exc:  # do not echo credential contents
        sys.stderr.write(f"proxy startup failed: {type(exc).__name__}\n")
        return 2
    fd = os.open(args.server_info, os.O_WRONLY | os.O_CREAT | os.O_TRUNC, 0o600)
    with os.fdopen(fd, "w", encoding="utf-8") as handle:
        handle.write(json.dumps(info))
    try:
        server.serve_forever()
    except KeyboardInterrupt:
        pass
    finally:
        server.server_close()
    return 0


if __name__ == "__main__":
    raise SystemExit(main())
