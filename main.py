#!/usr/bin/env python3
import base64
import http.client
import json
import os
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer

SECRET = os.environ["ZABBIX_WEBHOOK_SECRET"]
PORT = int(os.environ.get("PORT", "3000"))

SEVERITY_MARKS = {
    "5": "🚨",  # Disaster
    "4": "🔴",  # High
    "3": "🟠",  # Average
    "2": "🟡",  # Warning
    "1": "🔵",  # Information
    "0": "⚪",  # Not classified
}


def pick_mark(payload: dict) -> str:
    update_status = str(payload.get("event_update_status", "")).strip()
    event_value = str(payload.get("event_value", "")).strip()
    nseverity = str(payload.get("event_nseverity", "")).strip()

    if update_status == "1":
        return "🛠️"
    if event_value == "0":
        return "🟢"
    if event_value == "1":
        return SEVERITY_MARKS.get(nseverity, "🔴")
    return "⚪"


def send_telegram_text(api_token: str, payload: dict) -> None:
    conn = http.client.HTTPSConnection("api.telegram.org", timeout=15)
    path = f"/bot{api_token.strip()}/sendMessage"
    data = json.dumps(payload).encode("utf-8")
    headers = {"Content-Type": "application/json"}
    try:
        conn.request("POST", path, body=data, headers=headers)
        resp = conn.getresponse()
        resp_body = resp.read().decode("utf-8", errors="replace")
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status}: {resp_body}")
    finally:
        conn.close()


def send_telegram_photo(api_token: str, payload: dict, photo_bytes: bytes) -> None:
    conn = http.client.HTTPSConnection("api.telegram.org", timeout=20)
    path = f"/bot{api_token.strip()}/sendPhoto"
    boundary = f"----WebKitFormBoundary{uuid.uuid4().hex}"
    body = bytearray()

    fields = {
        "chat_id": str(payload["chat_id"]),
        "caption": payload.get("text", "")[:1024],
    }
    if payload.get("parse_mode"):
        fields["parse_mode"] = str(payload["parse_mode"])
    if payload.get("message_thread_id"):
        fields["message_thread_id"] = str(payload["message_thread_id"])

    for key, val in fields.items():
        body.extend(f"--{boundary}\r\n".encode("utf-8"))
        body.extend(f'Content-Disposition: form-data; name="{key}"\r\n\r\n'.encode("utf-8"))
        body.extend(f"{val}\r\n".encode("utf-8"))

    body.extend(f"--{boundary}\r\n".encode("utf-8"))
    body.extend(b'Content-Disposition: form-data; name="photo"; filename="graph.png"\r\n')
    body.extend(b"Content-Type: image/png\r\n\r\n")
    body.extend(photo_bytes)
    body.extend(f"\r\n--{boundary}--\r\n".encode("utf-8"))

    headers = {
        "Content-Type": f"multipart/form-data; boundary={boundary}",
        "Content-Length": str(len(body)),
    }
    try:
        conn.request("POST", path, body=bytes(body), headers=headers)
        resp = conn.getresponse()
        resp_body = resp.read().decode("utf-8", errors="replace")
        if resp.status != 200:
            raise RuntimeError(f"HTTP {resp.status}: {resp_body}")
    finally:
        conn.close()


class Handler(BaseHTTPRequestHandler):
    def _send(self, code: int, body: str = "ok") -> None:
        raw = body.encode("utf-8")
        self.send_response(code)
        self.send_header("Content-Type", "text/plain; charset=utf-8")
        self.send_header("Content-Length", str(len(raw)))
        self.end_headers()
        self.wfile.write(raw)

    def do_GET(self):
        if self.path.split("?", 1)[0] == "/health":
            self._send(200, "ok")
        else:
            self._send(404, "not found")

    def do_POST(self):
        if self.path.split("?", 1)[0] != "/zabbix":
            self._send(404, "not found")
            return

        if self.headers.get("X-Webhook-Secret", "") != SECRET:
            self._send(403, "forbidden")
            return

        api_token = self.headers.get("X-Api-Token", "").strip()
        if not api_token:
            self._send(400, "missing api_token header")
            return

        length = int(self.headers.get("Content-Length", "0"))
        raw = self.rfile.read(length)
        try:
            payload = json.loads(raw.decode("utf-8") or "{}")
        except json.JSONDecodeError:
            self._send(400, "bad json")
            return

        mark = pick_mark(payload)
        text = payload.get("text", "")
        payload["text"] = f"{mark} {text}" if text else mark

        photo_b64 = payload.pop("photo_base64", None)

        for key in (
            "api_token",
            "event_value",
            "event_update_status",
            "event_nseverity",
            "event_severity",
            "event_update_nseverity",
            "event_update_severity",
            "event_source",
            "event_tags",
            "tls_verify",
        ):
            payload.pop(key, None)

        try:
            if photo_b64:
                photo_bytes = base64.b64decode(photo_b64)
                send_telegram_photo(api_token, payload, photo_bytes)
            else:
                send_telegram_text(api_token, payload)
        except Exception as exc:
            print("telegram error:", exc)
            self._send(502, f"telegram error: {exc}")
            return

        self._send(200, "ok")

    def log_message(self, fmt, *args):
        print("%s - %s" % (self.address_string(), fmt % args))


if __name__ == "__main__":
    server = ThreadingHTTPServer(("0.0.0.0", PORT), Handler)
    print(f"listening on 0.0.0.0:{PORT}")
    server.serve_forever()
