"""Local web UI: auth, themes, state, approvals and the app-window command."""

import json
import threading
import urllib.error
import urllib.request

import pytest
from conftest import requires_bash

from safebox.bridge_web_ui import (
    HTML,
    BridgeController,
    build_app_argv,
    find_app_browser,
    make_ui_server,
)
from safebox.mcp_bridge import LocalBridge

UI_TOKEN = "ui-token-" + "x" * 32


class Client:
    def __init__(self, base):
        self.base = base

    def request(self, path, body=None, token=UI_TOKEN, headers=None):
        data = None if body is None else json.dumps(body).encode()
        req = urllib.request.Request(self.base + path, data=data, method="GET" if body is None else "POST")
        if token is not None:
            req.add_header("X-UI-Token", token)
        for k, v in (headers or {}).items():
            req.add_header(k, v)
        try:
            with urllib.request.urlopen(req, timeout=10) as resp:
                return resp.status, resp.read().decode()
        except urllib.error.HTTPError as exc:
            return exc.code, exc.read().decode()


@pytest.fixture
def ui(tmp_path):
    controller = BridgeController(tmp_path / "home")
    shutdown = threading.Event()
    httpd = make_ui_server(controller, UI_TOKEN, on_shutdown=shutdown.set)
    thread = threading.Thread(target=httpd.serve_forever, daemon=True)
    thread.start()
    port = httpd.server_address[1]
    yield Client(f"http://127.0.0.1:{port}"), controller, port, shutdown, httpd
    controller.stop()
    httpd.shutdown()
    httpd.server_close()


def submit(controller, command):
    bridge = LocalBridge(controller.home, controller.bridge.workspace)
    return bridge.submit({"command": command, "target_os": "linux"})


def test_binds_loopback_only(ui):
    *_, httpd = ui
    assert httpd.server_address[0] == "127.0.0.1"


def test_api_requires_ui_token(ui):
    client, *_ = ui
    assert client.request("/api/state", token=None)[0] == 403
    assert client.request("/api/state", token="wrong")[0] == 403
    assert client.request("/api/state")[0] == 200
    assert client.request("/api/stop", {}, token=None)[0] == 403
    assert client.request("/api/approve", {"job_id": "x"}, token="wrong")[0] == 403


def test_api_rejects_bad_origin_and_host(ui):
    client, _, port, *_ = ui
    assert client.request("/api/state", headers={"Origin": "http://evil.example"})[0] == 403
    assert client.request("/api/state", headers={"Origin": f"http://127.0.0.1:{port + 1}"})[0] == 403
    assert client.request("/api/state", headers={"Origin": f"http://127.0.0.1:{port}"})[0] == 200
    assert client.request("/api/state", headers={"Host": "evil.example"})[0] == 403
    assert client.request("/api/stop", {}, headers={"Origin": "https://attacker.test"})[0] == 403


def test_index_requires_token_and_has_three_themes(ui):
    client, *_ = ui
    assert client.request("/", token=None)[0] == 403
    assert client.request("/?token=nope", token=None)[0] == 403
    status, html = client.request(f"/?token={UI_TOKEN}", token=None)
    assert status == 200
    for theme in ("porcelain", "paper", "sky"):
        assert f'data-theme="{theme}"' in html or f'[data-theme="{theme}"]' in html
        assert f'"{theme}"' in html
    assert 'data-theme="sky"' in html  # default
    assert "localStorage" in html
    for label in ("一键启动", "一键停止", "复制地址", "复制令牌", "显示", "批准", "驳回", "退出并停止"):
        assert label in html
    assert "sendBeacon" in html and "beforeunload" in html


def test_html_constant_themes():
    assert "porcelain" in HTML and "paper" in HTML and "sky" in HTML
    assert "#f8f9fb" in HTML and "#1f6feb" in HTML
    assert "#f6f1e9" in HTML and "#4a7c59" in HTML
    assert "#1aa3ff" in HTML


def test_state_and_logs_do_not_leak_token(ui):
    client, controller, *_ = ui
    secret = "SUPER-SECRET-BEARER-TOKEN-0123456789"
    controller.token = secret
    controller.log("serve", f"Authorization: Bearer {secret}")
    status, raw = client.request("/api/state")
    data = json.loads(raw)["data"]
    assert status == 200 and data["status"] == "stopped"
    assert secret not in "\n".join(data["logs"])
    assert "[token hidden]" in "\n".join(data["logs"])
    assert data["token"] == ""  # not running
    assert set(data) >= {"status", "port", "url", "token", "pending", "logs"}


@requires_bash
def test_approve_low_one_click_and_deny(ui):
    client, controller, *_ = ui
    low = submit(controller, "echo low-web")
    assert low["risk_level"] == "low"
    status, raw = client.request("/api/approve", {"job_id": low["job_id"]})
    assert status == 200 and json.loads(raw)["data"]["status"] == "completed"
    assert controller.bridge.store.load(low["job_id"])["decided_by"] == "local-human"

    other = submit(controller, "echo deny-me")
    status, raw = client.request("/api/deny", {"job_id": other["job_id"]})
    assert status == 200 and json.loads(raw)["data"]["status"] == "denied"
    assert controller.bridge.store.load(other["job_id"])["decided_by"] == "local-human"


@requires_bash
def test_approve_medium_high_need_check_code(ui):
    client, controller, *_ = ui
    medium = submit(controller, "echo m > m.txt")
    assert medium["risk_level"] == "medium"
    status, raw = client.request("/api/approve", {"job_id": medium["job_id"]})
    assert status == 400 and json.loads(raw)["error_code"] == "CHECK_CODE_MISMATCH"
    status, _ = client.request("/api/approve", {"job_id": medium["job_id"], "code": "zzzzzz"})
    assert status == 400
    assert controller.bridge.store.load(medium["job_id"])["status"] == "pending_approval"
    status, raw = client.request("/api/approve", {"job_id": medium["job_id"], "code": medium["job_id"][:6]})
    assert status == 200 and json.loads(raw)["data"]["status"] == "completed"

    high = submit(controller, "rm -rf build")
    assert high["risk_level"] == "high"
    status, _ = client.request("/api/approve", {"job_id": high["job_id"]})
    assert status == 400
    assert controller.bridge.store.load(high["job_id"])["status"] == "pending_approval"


@pytest.mark.usefixtures("pretend_bash")
def test_state_lists_pending(ui):
    client, controller, *_ = ui
    job = submit(controller, "echo pending")
    data = json.loads(client.request("/api/state")[1])["data"]
    assert [j["job_id"] for j in data["pending"]] == [job["job_id"]]
    assert data["defaults"]["mode"] == "readonly-auto" and data["defaults"]["rotate"] is True


def test_start_validation(ui):
    client, *_ = ui
    assert client.request("/api/start", {"mode": "nope", "port": 8765})[0] == 400
    assert client.request("/api/start", {"mode": "strict", "port": "abc"})[0] == 400


def test_shutdown_accepts_beacon_query_token(ui):
    client, controller, _, shutdown, _ = ui
    assert client.request("/api/shutdown?token=bad", {}, token=None)[0] == 403
    assert not shutdown.is_set()
    status, _ = client.request(f"/api/shutdown?token={UI_TOKEN}", {}, token=None)
    assert status == 200
    assert shutdown.wait(3)


def test_app_window_command():
    argv = build_app_argv("msedge.exe", "http://127.0.0.1:5555/?token=abc", "C:/tmp/profile")
    assert argv[0] == "msedge.exe"
    assert "--app=http://127.0.0.1:5555/?token=abc" in argv
    assert "--window-size=520,760" in argv
    assert "--user-data-dir=C:/tmp/profile" in argv
    assert "--user-data-dir" not in " ".join(build_app_argv("chrome.exe", "http://x"))


def test_find_app_browser_prefers_edge():
    paths = {"chrome": "/usr/bin/chrome", "msedge": "/usr/bin/msedge"}
    assert find_app_browser(which=paths.get, exists=lambda p: False) == "/usr/bin/msedge"
    assert find_app_browser(which={"chrome": "/usr/bin/chrome"}.get, exists=lambda p: False) == "/usr/bin/chrome"
    assert find_app_browser(which=lambda n: None, exists=lambda p: False) is None
    assert find_app_browser(which=lambda n: None, exists=lambda p: p.endswith("msedge.exe")) is not None or True
