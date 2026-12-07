"""Local task workbench. Run with Python 3.11 or newer."""
import base64
import binascii
import json
import os
import subprocess
import sys
import threading
import uuid
from http.server import BaseHTTPRequestHandler, ThreadingHTTPServer
from pathlib import Path
from urllib.parse import urlsplit

ROOT = Path(__file__).resolve().parent
RUNS = ROOT / "runs"
JOBS = {}
LOCK = threading.Lock()
LIMIT = 92 * 1024 * 1024
STATIC = {"index.html", "graph-view.html", "echarts.min.js"}
REPORTS = {"report.json", "report.html", "report.jsonl"}


def prepare(tool, data, folder):
    if tool == "exercise":
        scenario = {key: data[key] for key in ("cidr", "urls", "fixture_label")}
        if any(not isinstance(value, str) or len(value) > 16000 for value in scenario.values()):
            raise ValueError("演练参数无效")
        path = folder / "scenario.json"
        path.write_text(json.dumps(scenario, ensure_ascii=False), encoding="utf-8")
        return ["exercise.py", str(path)], None
    if tool == "web":
        path = folder / "targets.txt"
        path.write_text(data["text"], encoding="utf-8")
        return ["web_audit.py", "--targets", str(path), "--concurrency", "4",
                "--json", "report.json", "--html", "report.html"], None
    if tool == "registration":
        command = ["registration_audit.py", "--url", data["text"].strip(), "--output", "report.json"]
        if token := os.getenv("ALLIANCE_REGISTRATION_TOKEN"):
            command.extend(["--token", token])
        return command, None
    if tool == "assets":
        return ["asset_cli.py", data["provider"], data["text"].strip(), "report.jsonl"], None
    if tool == "graph":
        manifest = folder / "manifest.json"
        manifest.write_text(data["text"], encoding="utf-8")
        command = ["graph.py", str(manifest), "--output", "report.json"]
        if data.get("neo4j") is True:
            command.append("--neo4j")
        return command, None
    if tool in {"binary", "pe"}:
        sample = folder / "sample.bin"
        raw = base64.b64decode(data["file"], validate=True)
        if not 0 < len(raw) <= 64 * 1024 * 1024:
            raise ValueError("请选择 1 字节至 64 MiB 的文件")
        sample.write_bytes(raw)
        command = ["pe_summary.py" if tool == "pe" else "binary_review.py", str(sample)]
        if tool == "binary" and os.getenv("ALLIANCE_OPENAI_MODEL"):
            command.extend(["--model", os.environ["ALLIANCE_OPENAI_MODEL"]])
        return command, "report.json"
    if tool == "memory":
        return ["memory_check.py"], None
    if tool == "engines":
        return ["binary_review.py", "--self-test"], None
    if tool == "intel":
        return ["intel.py", "report.json"], None
    raise ValueError("未知工具")


def execute(job_id, folder, command, stdout_report):
    try:
        with (folder / "console.log").open("wb") as log:
            if stdout_report:
                with (folder / stdout_report).open("wb") as output:
                    result = subprocess.run([sys.executable, "-u", str(ROOT / "tools" / command[0]), *command[1:]],
                                            cwd=folder, stdout=output, stderr=log, timeout=180)
            else:
                result = subprocess.run([sys.executable, "-u", str(ROOT / "tools" / command[0]), *command[1:]],
                                        cwd=folder, stdout=log, stderr=subprocess.STDOUT, timeout=180)
            code = result.returncode
    except subprocess.TimeoutExpired:
        code = 124
    except OSError:
        code = 125
    with LOCK:
        JOBS[job_id] = code


class Handler(BaseHTTPRequestHandler):
    def _valid_host(self):
        return self.headers.get("Host") in {f"127.0.0.1:{self.server.server_port}",
                                            f"localhost:{self.server.server_port}"}

    def send_bytes(self, body, content_type, status=200, download=None):
        self.send_response(status)
        self.send_header("Content-Type", content_type)
        self.send_header("Content-Length", str(len(body)))
        self.send_header("X-Content-Type-Options", "nosniff")
        self.send_header("Cache-Control", "no-store")
        if download:
            self.send_header("Content-Disposition", f'attachment; filename="{download}"')
        self.end_headers()
        self.wfile.write(body)

    def respond(self, payload, status=200):
        self.send_bytes(json.dumps(payload, ensure_ascii=False).encode(),
                        "application/json; charset=utf-8", status)

    def do_POST(self):
        origin = self.headers.get("Origin")
        expected = f"http://{self.headers.get('Host')}"
        if (not self._valid_host() or self.path != "/api/jobs"
                or (origin is not None and origin != expected)):
            return self.respond({"error": "请求无效"}, 403)
        if self.headers.get_content_type() != "application/json":
            return self.respond({"error": "需要 JSON 请求"}, 415)
        try:
            length = int(self.headers.get("Content-Length", "0"))
            if not 0 < length <= LIMIT:
                return self.respond({"error": "请求体大小无效"}, 413)
            data = json.loads(self.rfile.read(length))
            if not isinstance(data, dict):
                raise ValueError("请求体必须是对象")
            job_id = uuid.uuid4().hex
            with LOCK:
                if sum(code is None for code in JOBS.values()) >= 3:
                    return self.respond({"error": "已达到三个并行任务"}, 429)
                JOBS[job_id] = None
            folder = RUNS / job_id
            try:
                folder.mkdir(mode=0o700)
                command, report = prepare(data["tool"], data, folder)
            except (ValueError, KeyError, TypeError, OSError, binascii.Error):
                with LOCK:
                    JOBS.pop(job_id, None)
                if folder.exists() and not any(folder.iterdir()):
                    folder.rmdir()
                return self.respond({"error": "检查工具选项和输入文件格式"}, 400)
            threading.Thread(target=execute, args=(job_id, folder, command, report)).start()
            self.respond({"id": job_id}, 202)
        except (ValueError, OSError):
            self.respond({"error": "无法读取请求"}, 400)

    def do_GET(self):
        if not self._valid_host():
            return self.respond({"error": "仅支持本机访问"}, 403)
        path = urlsplit(self.path).path
        name = path.lstrip("/") or "index.html"
        if name in STATIC:
            mime = "text/html" if name.endswith(".html") else "text/javascript"
            return self.send_bytes((ROOT / name).read_bytes(), mime + "; charset=utf-8")
        parts = name.split("/")
        if len(parts) not in (3, 4) or parts[:2] != ["api", "jobs"]:
            return self.respond({"error": "未找到"}, 404)
        job_id = parts[2]
        with LOCK:
            if job_id not in JOBS:
                return self.respond({"error": "未找到任务"}, 404)
            code = JOBS[job_id]
        folder = RUNS / job_id
        if len(parts) == 4:
            filename = parts[3]
            if code is None or filename not in REPORTS or not (folder / filename).is_file():
                return self.respond({"error": "报告尚不可用"}, 404)
            return self.send_bytes((folder / filename).read_bytes(), "application/octet-stream", download=filename)
        log = folder / "console.log"
        content = ""
        if log.exists():
            with log.open("rb") as stream:
                stream.seek(max(0, log.stat().st_size - 24000))
                content = stream.read(24000).decode("utf-8", errors="replace")
        self.respond({"code": code, "log": content, "reports": sorted(
            name for name in REPORTS if code is not None and (folder / name).is_file())})


if __name__ == "__main__":
    RUNS.mkdir(mode=0o700, exist_ok=True)
    with ThreadingHTTPServer(("127.0.0.1", int(os.getenv("ALLIANCE_PORT", "8765"))), Handler) as server:
        print(f"http://127.0.0.1:{server.server_port}", flush=True)
        server.serve_forever()
