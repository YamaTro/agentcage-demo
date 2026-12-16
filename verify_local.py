import asyncio
import socket
import sys
from pathlib import Path

PACKAGE_ROOT = Path(__file__).resolve().parent
sys.path.insert(0, str(PACKAGE_ROOT))

from fastapi.testclient import TestClient
from pydantic import ValidationError

from agentcage.models import ScanReport
from agentcage.server import app

JS_BUNDLE = "index-CF-xJXvQ.js"
EXAMPLE = PACKAGE_ROOT / "../../agentcage/examples/02_trifecta_mcp.json"


def test_event_loop() -> asyncio.AbstractEventLoop:
    loop = asyncio.new_event_loop()
    reader, writer = socket.socketpair()
    with reader, writer:
        try:
            writer.send(b"\0")
        except PermissionError:
            # Let asyncio check for work even if the sandbox blocks its
            # cross-thread wakeup socket.
            def wake_loop() -> None:
                loop.call_later(0.05, wake_loop)

            wake_loop()
    return loop


def check(label: str, status: int, matches: bool, details: str = "") -> bool:
    passed = status == 200 and matches
    result = "PASS" if passed else "FAIL"
    print(f"{label} -> {status} {result}{details}")
    return passed


def main() -> int:
    results = []
    with TestClient(
        app,
        backend_options={"loop_factory": test_event_loop},
        follow_redirects=False,
        raise_server_exceptions=False,
    ) as client:
        response = client.get("/api/health")
        try:
            health = response.json()
        except ValueError:
            health = None
        results.append(check("GET /api/health", response.status_code, health == {"status": "ok"}))

        response = client.get("/")
        has_ui = 'id="root"' in response.text and JS_BUNDLE in response.text
        results.append(check("GET /", response.status_code, has_ui))

        response = client.get(f"/{JS_BUNDLE}")
        results.append(check(f"GET /{JS_BUNDLE}", response.status_code, True))

        sample = {"path": EXAMPLE.name, "content": EXAMPLE.read_text(encoding="utf-8")}
        response = client.post("/api/scan", json={"files": [sample]})
        try:
            report = ScanReport.model_validate_json(response.content)
        except ValidationError:
            results.append(check("POST /api/scan", response.status_code, False, " (invalid scan report)"))
        else:
            findings = len(report.findings)
            toxic_flows = len(report.graph.toxic_flows)
            results.append(check(
                "POST /api/scan",
                response.status_code,
                findings == 4 and toxic_flows == 1,
                f" (findings={findings}, toxic_flows={toxic_flows})",
            ))

    return 0 if all(results) else 1


if __name__ == "__main__":
    raise SystemExit(main())
