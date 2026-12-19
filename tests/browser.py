"""最小的无头 Chrome 驱动（CDP over websocket），用于浏览器端 E2E 测试，无需 selenium。"""
import asyncio
import json
import os
import shutil
import socket
import subprocess
import tempfile
import time
import urllib.request

import websockets

CHROME_PATHS = ["/Applications/Google Chrome.app/Contents/MacOS/Google Chrome",
                shutil.which("google-chrome") or "", shutil.which("chromium") or ""]


def find_chrome():
    return next((p for p in CHROME_PATHS if p and os.path.exists(p)), None)


def free_port():
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        return s.getsockname()[1]


class Chrome:
    def __init__(self):
        self.port = free_port()
        self.profile = tempfile.mkdtemp(prefix="pqshift-chrome-")
        self.proc = subprocess.Popen(
            [find_chrome(), "--headless=new", f"--remote-debugging-port={self.port}",
             f"--user-data-dir={self.profile}", "--no-first-run", "--no-proxy-server",
             "--disable-gpu", "about:blank"],
            stdout=subprocess.DEVNULL, stderr=subprocess.DEVNULL)
        opener = urllib.request.build_opener(urllib.request.ProxyHandler({}))
        for _ in range(100):
            try:
                tabs = json.loads(opener.open(f"http://127.0.0.1:{self.port}/json").read())
                self.ws_url = next(t["webSocketDebuggerUrl"] for t in tabs if t["type"] == "page")
                break
            except Exception:
                time.sleep(0.1)
        else:
            raise RuntimeError("Chrome 启动失败")
        self.loop = asyncio.new_event_loop()
        self.ws = self.loop.run_until_complete(websockets.connect(self.ws_url, max_size=None))
        self._id = 0
        self.console = []
        self.cmd("Runtime.enable")
        self.cmd("Page.enable")

    async def _cmd(self, method, params, timeout):
        self._id += 1
        my = self._id
        await self.ws.send(json.dumps({"id": my, "method": method, "params": params or {}}))
        deadline = time.time() + timeout
        while True:
            msg = json.loads(await asyncio.wait_for(self.ws.recv(), max(0.1, deadline - time.time())))
            if msg.get("method") == "Runtime.consoleAPICalled":
                self.console.append(" ".join(str(a.get("value", a.get("description"))) for a in msg["params"]["args"]))
            elif msg.get("method") == "Runtime.exceptionThrown":
                self.console.append("EXC " + json.dumps(msg["params"]["exceptionDetails"])[:500])
            if msg.get("id") == my:
                if "error" in msg:
                    raise RuntimeError(msg["error"])
                return msg["result"]

    def cmd(self, method, params=None, timeout=30):
        return self.loop.run_until_complete(self._cmd(method, params, timeout))

    def goto(self, url, ready="document.readyState === 'complete'", timeout=20):
        self.cmd("Page.navigate", {"url": url})
        self.wait(ready, timeout)

    def js(self, expr, timeout=60):
        """执行表达式（可返回 Promise），返回 JSON 值；页面里抛异常则在 Python 抛出"""
        r = self.cmd("Runtime.evaluate", {"expression": expr, "awaitPromise": True, "returnByValue": True},
                     timeout=timeout)
        if "exceptionDetails" in r:
            d = r["exceptionDetails"]
            raise AssertionError(d.get("exception", {}).get("description") or d.get("text"))
        return r["result"].get("value")

    def wait(self, expr, timeout=20):
        end = time.time() + timeout
        while time.time() < end:
            try:
                if self.js(f"!!({expr})", timeout=5):
                    return
            except AssertionError:
                pass
            time.sleep(0.1)
        raise TimeoutError(f"等待超时：{expr}\n控制台：{self.console[-10:]}")

    def close(self):
        try:
            self.loop.run_until_complete(self.ws.close())
        finally:
            self.proc.kill()
            self.proc.wait()
            shutil.rmtree(self.profile, ignore_errors=True)
