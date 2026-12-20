"""PQShift demo 后端：python server.py 后打开 http://127.0.0.1:8787"""
import json
import os
import re
import threading
import time
import traceback
import warnings
from collections import defaultdict, deque
from http.server import ThreadingHTTPServer, BaseHTTPRequestHandler
from pathlib import Path

warnings.filterwarnings("ignore")

from pqshift.scanner import Scanner, CHAINS, summarize  # noqa: E402
from pqshift.pubkey import RecoveryError, recover_for_address, recover_from_tx  # noqa: E402
from web3.exceptions import TransactionNotFound  # noqa: E402
from pqshift.migration import MigrationDemo  # noqa: E402
from pqshift.keygen import keygen  # noqa: E402

WEB = (Path(__file__).parent / "web").resolve()
MIME = {".html": "text/html; charset=utf-8", ".css": "text/css; charset=utf-8",
        ".js": "application/javascript; charset=utf-8", ".json": "application/json",
        ".svg": "image/svg+xml", ".png": "image/png"}
MAX_ADDRESSES = 20
MAX_MESSAGE = 1000
MAX_BODY = 100_000
HIDDEN = {"test.html"}  # 仅供本地测试的页面，线上不提供
# 每个 IP 每分钟的请求上限，以及同时进行的重任务数量
RATE = {"/api/scan": 10, "/api/recover": 10, "/api/keygen": 20, "/api/migrate": 3}
HEAVY = threading.BoundedSemaphore(int(os.environ.get("PQSHIFT_MAX_JOBS", "4")))
SECURITY_HEADERS = {
    "X-Content-Type-Options": "nosniff",
    "X-Frame-Options": "DENY",
    "Referrer-Policy": "no-referrer",
    "Permissions-Policy": "camera=(), microphone=(), geolocation=()",
    "Content-Security-Policy": (
        "default-src 'self'; script-src 'self'; style-src 'self' 'unsafe-inline'; "
        "img-src 'self' data:; connect-src 'self' https://*.bnbchain.org https://*.bnbchain.org:8545 https://*.publicnode.com; "
        "object-src 'none'; base-uri 'none'; frame-ancestors 'none'; form-action 'self'"),
}
_hits: dict = defaultdict(deque)
_hits_lock = threading.Lock()


def rate_ok(ip: str, path: str) -> bool:
    """滑动窗口限流，60 秒内超过 RATE[path] 次即拒绝"""
    limit = RATE.get(path)
    if limit is None:
        return True
    now, q = time.monotonic(), None
    with _hits_lock:
        q = _hits[(ip, path)]
        while q and now - q[0] > 60:
            q.popleft()
        if len(q) >= limit:
            return False
        q.append(now)
        if len(_hits) > 10_000:  # 防止内存被大量 IP 撑爆
            for k in [k for k, v in _hits.items() if not v or now - v[-1] > 60]:
                del _hits[k]
        return True


def static_file(url_path: str):
    """只返回 web/ 目录内、白名单扩展名的文件，防止路径穿越"""
    rel = url_path.split("?", 1)[0].lstrip("/") or "index.html"
    p = (WEB / rel).resolve()
    if WEB not in p.parents or p.suffix not in MIME or not p.is_file():
        return None
    if p.relative_to(WEB).as_posix() in HIDDEN and not os.environ.get("PQSHIFT_DEV"):
        return None
    return p


class Handler(BaseHTTPRequestHandler):
    server_version = "PQShift"
    sys_version = ""
    timeout = 30  # 慢连接不占住线程

    def end_headers(self):
        for k, v in SECURITY_HEADERS.items():
            self.send_header(k, v)
        super().end_headers()

    def _ip(self):
        # 只信任本机反向代理（Caddy）给出的客户端 IP
        if self.client_address[0] == "127.0.0.1" and self.headers.get("X-Forwarded-For"):
            return self.headers["X-Forwarded-For"].split(",")[-1].strip()
        return self.client_address[0]

    def _json(self, code, obj):
        body = json.dumps(obj, ensure_ascii=False).encode()
        self.send_response(code)
        self.send_header("Content-Type", "application/json; charset=utf-8")
        self.send_header("Content-Length", str(len(body)))
        self.send_header("Cache-Control", "no-store")
        self.end_headers()
        self.wfile.write(body)

    def do_GET(self):
        if self.path == "/api/chains":
            self._json(200, {k: v["name"] for k, v in CHAINS.items()})
            return
        p = static_file(self.path)
        if p is None:
            self._json(404, {"error": "not found"})
            return
        body = p.read_bytes()
        self.send_response(200)
        self.send_header("Content-Type", MIME[p.suffix])
        self.send_header("Content-Length", str(len(body)))
        self.end_headers()
        self.wfile.write(body)

    def do_POST(self):
        if self.path not in RATE:
            self._json(404, {"error": "not found"})
            return
        try:
            length = int(self.headers.get("Content-Length") or 0)
        except ValueError:
            length = -1
        if not 0 <= length <= MAX_BODY:
            self.close_connection = True
            self._json(413, {"error": "请求体过大"})
            return
        if not rate_ok(self._ip(), self.path):
            self._json(429, {"error": "请求太频繁，请一分钟后再试"})
            return
        if not HEAVY.acquire(timeout=5):
            self._json(503, {"error": "服务器繁忙，请稍后再试"})
            return
        try:
            self._handle(json.loads(self.rfile.read(length) or b"{}"))
        except json.JSONDecodeError:
            self._json(400, {"error": "请求格式错误"})
        finally:
            HEAVY.release()

    def _handle(self, req):
        if not isinstance(req, dict):
            raise json.JSONDecodeError("not an object", "", 0)
        try:
            if self.path == "/api/scan":
                chain = req.get("chain", "bsc")
                addrs = [a.strip() for a in req.get("addresses", []) if a.strip()][:MAX_ADDRESSES]
                scanner = Scanner(chain)
                results = []
                for line in addrs:
                    # 每行：地址 [交易哈希]，交易哈希可选，用于还原公钥
                    a, *rest = line.replace(",", " ").split()
                    try:
                        results.append(scanner.scan(a, tx_hash=rest[0] if rest else None))
                    except ValueError as e:
                        self._json(400, {"error": str(e)})
                        return
                self._json(200, {"chain": CHAINS[chain]["name"],
                                 "summary": summarize(results),
                                 "findings": [f.to_dict() for f in results]})
            elif self.path == "/api/recover":
                chain = req.get("chain", "bsc")
                if chain not in CHAINS:
                    raise ValueError(f"不支持的链：{chain}")
                address, tx = (req.get("address") or "").strip(), (req.get("tx") or "").strip()
                if tx and not re.fullmatch(r"0x[0-9a-fA-F]{64}", tx):
                    raise ValueError("交易哈希格式错误，应为 0x 开头的 64 位十六进制")
                w3 = Scanner(chain).w3
                try:
                    if address:
                        res = recover_for_address(w3, address, tx or None, max_blocks=0)
                    elif tx:
                        res = recover_from_tx(w3, tx)
                    else:
                        raise ValueError("请填写地址或交易哈希")
                except (RecoveryError, TransactionNotFound) as e:
                    if isinstance(e, TransactionNotFound):
                        raise ValueError(f"{CHAINS[chain]['name']} 上找不到这笔交易，检查一下所选的链")
                    raise ValueError(str(e))
                self._json(200, {**res, "chain": CHAINS[chain]["name"]})
            elif self.path == "/api/keygen":
                msg = str(req.get("message") or "PQShift")
                if len(msg) > MAX_MESSAGE:
                    raise ValueError(f"消息最多 {MAX_MESSAGE} 个字符")
                self._json(200, keygen(str(req.get("alg", "mldsa65")), msg))
            elif self.path == "/api/migrate":
                demo = MigrationDemo()
                self._json(200, {"steps": demo.run_all()})
            else:
                self._json(404, {"error": "not found"})
        except ValueError as e:
            self._json(400, {"error": str(e)})
        except Exception:
            # 细节只写服务器日志，不返回给客户端（可能含 RPC 地址、路径等）
            traceback.print_exc()
            self._json(500, {"error": "服务器内部错误，请稍后再试"})

    def log_message(self, fmt, *args):
        print("[http]", fmt % args)


if __name__ == "__main__":
    host = os.environ.get("PQSHIFT_HOST", "127.0.0.1")
    port = int(os.environ.get("PQSHIFT_PORT", "8787"))
    print(f"PQShift demo: http://{host}:{port}")
    ThreadingHTTPServer((host, port), Handler).serve_forever()
