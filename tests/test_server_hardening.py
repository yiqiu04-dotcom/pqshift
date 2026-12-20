"""后端加固：安全头、限流、请求体上限、错误脱敏、测试页隐藏"""
import json
import threading
import urllib.error
import urllib.request
from http.server import ThreadingHTTPServer

import pytest

import server


@pytest.fixture()
def base(monkeypatch):
    monkeypatch.delenv("PQSHIFT_DEV", raising=False)
    server._hits.clear()
    srv = ThreadingHTTPServer(("127.0.0.1", 0), server.Handler)
    threading.Thread(target=srv.serve_forever, daemon=True).start()
    yield f"http://127.0.0.1:{srv.server_address[1]}"
    srv.shutdown()


_open = urllib.request.build_opener(urllib.request.ProxyHandler({})).open  # 绕过系统代理


def req(url, body=None, headers=None):
    data = body if isinstance(body, bytes) or body is None else json.dumps(body).encode()
    r = urllib.request.Request(url, data=data, headers=headers or {}, method="POST" if data is not None else "GET")
    try:
        with _open(r, timeout=30) as resp:
            return resp.status, dict(resp.headers), resp.read()
    except urllib.error.HTTPError as e:
        return e.code, dict(e.headers), e.read()


def test_security_headers_and_hidden_test_page(base):
    code, h, _ = req(base + "/index.html")
    assert code == 200
    assert h["X-Frame-Options"] == "DENY" and "frame-ancestors 'none'" in h["Content-Security-Policy"]
    assert h["X-Content-Type-Options"] == "nosniff"
    assert req(base + "/test.html")[0] == 404


def test_body_limit_and_unknown_route(base):
    assert req(base + "/api/keygen", b"x" * (server.MAX_BODY + 1))[0] == 413
    assert req(base + "/api/nope", {})[0] == 404
    assert req(base + "/api/keygen", b"not json")[0] == 400


def test_rate_limit(base):
    codes = [req(base + "/api/migrate", b"[]")[0] for _ in range(server.RATE["/api/migrate"] + 1)]
    assert codes[-1] == 429 and 429 not in codes[:-1]


def test_internal_error_is_sanitized(base, monkeypatch):
    def boom(*a):
        raise RuntimeError("secret rpc https://key@node")
    monkeypatch.setattr(server, "keygen", boom)
    code, _, body = req(base + "/api/keygen", {"alg": "mldsa65", "message": "x"})
    assert code == 500 and b"secret" not in body
