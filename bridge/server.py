"""NongDeemak v5.0 Multi-Threaded Local Bridge Server (127.0.0.1 Only + 6-Digit PIN)."""

import json
import os
import secrets
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from typing import Any, Dict
from urllib.parse import parse_qs, urlparse

from bridge.adb_tools import (
    audit_device, connect_device, device_system_info, disconnect_device,
    fastboot_action, fastboot_list, list_devices, pair_device,
    reboot_mode, remediate_device,
)
from bridge.core import RULES, VERSION, inspect_token, run_guardrails, scan_local_dir, scan_text_items

ROOT = Path(__file__).resolve().parent.parent
APP_HTML_PATH = ROOT / "app" / "index.html"
ALLOWED_ORIGINS = {"http://127.0.0.1:8765", "http://localhost:8765", "null"}
BRIDGE_PIN = os.environ.get("DEEMAK_PIN") or f"{secrets.randbelow(900000) + 100000}"


class Handler(BaseHTTPRequestHandler):
    def log_message(self, fmt: str, *args: Any) -> None:
        return

    def _add_cors(self) -> None:
        origin = self.headers.get("Origin", "")
        if origin in ALLOWED_ORIGINS:
            self.send_header("Access-Control-Allow-Origin", origin)
            self.send_header("Access-Control-Allow-Methods", "GET, POST, OPTIONS")
            self.send_header("Access-Control-Allow-Headers", "Content-Type, X-Deemak-Pin")
            self.send_header("Access-Control-Allow-Private-Network", "true")

    def _send_json(self, data: Any, status: int = 200) -> None:
        raw = json.dumps(data, ensure_ascii=False).encode("utf-8")
        try:
            self.send_response(status)
            self.send_header("Content-Type", "application/json; charset=utf-8")
            self.send_header("Content-Length", str(len(raw)))
            self._add_cors()
            self.end_headers()
            self.wfile.write(raw)
        except (BrokenPipeError, ConnectionResetError):
            pass

    def _check_pin(self) -> bool:
        return secrets.compare_digest(self.headers.get("X-Deemak-Pin", ""), BRIDGE_PIN)

    def do_OPTIONS(self) -> None:
        self.send_response(204)
        self._add_cors()
        self.end_headers()

    def do_GET(self) -> None:
        parsed = urlparse(self.path)
        qs = parse_qs(parsed.query)
        try:
            if parsed.path in ("/", "/index.html"):
                html = APP_HTML_PATH.read_text(encoding="utf-8")
                meta = f'<meta name="deemak-pin" content="{BRIDGE_PIN}">'
                raw = html.replace("</head>", f"  {meta}\n</head>", 1).encode("utf-8")
                self.send_response(200)
                self.send_header("Content-Type", "text/html; charset=utf-8")
                self.send_header("Content-Length", str(len(raw)))
                self.end_headers()
                self.wfile.write(raw)
                return
            if parsed.path == "/api/health":
                return self._send_json({"ok": True, "version": VERSION})
            if parsed.path == "/api/rules":
                return self._send_json({"rules": RULES})
            if not self._check_pin():
                return self._send_json({"error": "กรุณากรอก PIN 6 หลักจาก Termux ให้ถูกต้อง"}, 401)
            if parsed.path == "/api/device/list":
                return self._send_json(list_devices())
            if parsed.path == "/api/device/fastboot":
                return self._send_json(fastboot_list())
            if parsed.path == "/api/device/audit":
                return self._send_json(audit_device(qs.get("serial", [""])[0]))
            if parsed.path == "/api/device/system":
                return self._send_json(device_system_info(qs.get("serial", [""])[0]))
            return self._send_json({"error": "Not found"}, 404)
        except Exception as exc:
            return self._send_json({"error": str(exc)}, 400)

    def do_POST(self) -> None:
        parsed = urlparse(self.path)
        length = int(self.headers.get("Content-Length", "0"))
        if length > 12_000_000:
            return self._send_json({"error": "ขนาดข้อมูลใหญ่เกินกำหนด"}, 413)
        try:
            body: Dict[str, Any] = json.loads(self.rfile.read(length).decode("utf-8") or "{}")
            p = parsed.path
            if p == "/api/scan-files":
                return self._send_json(scan_text_items(body.get("items", []), body.get("project_name", "Upload")))
            if p == "/api/guardrails":
                return self._send_json(run_guardrails(body.get("text", "")))
            if p == "/api/inspect":
                return self._send_json(inspect_token(body.get("text", "")))
            if not self._check_pin():
                return self._send_json({"error": "กรุณากรอก PIN 6 หลักให้ถูกต้อง"}, 401)
            if p == "/api/scan-path":
                return self._send_json(scan_local_dir(body.get("path", "")))
            if p == "/api/device/pair":
                return self._send_json(pair_device(body.get("addr", ""), body.get("code", "")))
            if p == "/api/device/connect":
                return self._send_json(connect_device(body.get("addr", "")))
            if p == "/api/device/disconnect":
                return self._send_json(disconnect_device(body.get("serial", "")))
            if p == "/api/device/remediate":
                return self._send_json(remediate_device(body.get("serial", ""), body.get("action", ""), body.get("package", "")))
            if p == "/api/device/reboot":
                return self._send_json(reboot_mode(body.get("serial", ""), body.get("mode", "normal")))
            if p == "/api/device/fastboot-action":
                return self._send_json(fastboot_action(body.get("serial", ""), body.get("action", "")))
            return self._send_json({"error": "Not found"}, 404)
        except Exception as exc:
            return self._send_json({"error": str(exc)}, 400)


def main() -> None:
    port = 8765
    srv = ThreadingHTTPServer(("127.0.0.1", port), Handler)
    print(f"🛡️ NongDeemak v{VERSION} Bridge กำลังทำงานที่ http://127.0.0.1:{port}")
    print(f"🔑 PIN เชื่อมต่อจากแอป APK: {BRIDGE_PIN}")
    print("   (กด Ctrl+C เพื่อหยุดเซิร์ฟเวอร์)")
    try:
        srv.serve_forever()
    except KeyboardInterrupt:
        print("\nปิดเซิร์ฟเวอร์เรียบร้อย")


if __name__ == "__main__":
    main()
