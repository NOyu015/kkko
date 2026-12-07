import argparse
import asyncio
import html
import json
import re
import time
from dataclasses import asdict, dataclass
from pathlib import Path
from urllib.parse import parse_qsl, urlsplit, urlunsplit

import aiohttp

MAX_BODY = 1024 * 1024
HEADERS = {
    "Content-Security-Policy": "缺少内容安全策略",
    "Strict-Transport-Security": "缺少 HSTS",
    "X-Content-Type-Options": "缺少 MIME 类型保护",
    "X-Frame-Options": "缺少框架嵌入保护",
    "Referrer-Policy": "缺少来源信息策略",
    "Permissions-Policy": "缺少浏览器权限策略",
}
SIGNATURES = {
    "SQL": (
        r"SQL syntax.*MySQL", r"ORA-\d{5}", r"PostgreSQL.*ERROR",
        r"SQLiteException", r"Unclosed quotation mark", r"SQLSTATE\[\w+\]",
        r"Microsoft OLE DB Provider",
    ),
    "STACK_TRACE": (
        r"Traceback \(most recent call last\)", r"java\.lang\.\w+Exception",
        r"System\.NullReferenceException", r"Fatal error:.* on line \d+",
    ),
    "DEBUG": (r"Werkzeug Debugger", r"Django Version:", r"APP_DEBUG\s*=\s*true"),
}


@dataclass
class Finding:
    category: str
    severity: str
    title: str
    evidence: str


def display_url(url):
    parsed = urlsplit(url)
    return urlunsplit((parsed.scheme, parsed.netloc, parsed.path,
                       "[redacted]" if parsed.query else "", ""))


class WebAudit:
    def __init__(self, concurrency=20, timeout=15):
        if not 1 <= concurrency <= 100 or timeout <= 0:
            raise ValueError("并发数须为 1–100，超时须大于 0")
        self.concurrency = concurrency
        self.timeout = timeout
        self.results = []

    @staticmethod
    def validate_url(url):
        try:
            parsed = urlsplit(url)
            port = parsed.port
            return (
                parsed.scheme in ("http", "https") and bool(parsed.hostname)
                and parsed.username is None and parsed.password is None
                and (port is None or port > 0)
                and not any(char.isspace() for char in url)
            )
        except ValueError:
            return False

    @staticmethod
    def inspect_headers(headers, url):
        findings = []
        https = urlsplit(url).scheme == "https"
        csp = headers.getall("Content-Security-Policy", [])
        framing = any(
            re.search(r"(?:^|[;,])\s*frame-ancestors\s+[^;,\s]", policy, re.I)
            for policy in csp
        )
        for name, title in HEADERS.items():
            if (name == "Strict-Transport-Security" and not https
                    or name == "X-Frame-Options" and framing):
                continue
            if not headers.get(name, "").strip():
                findings.append(Finding("Security Headers", "LOW", title, name))
        if not https:
            findings.append(Finding("Transport Security", "MEDIUM", "使用未加密 HTTP", "HTTP"))
        for name in ("Server", "X-Powered-By"):
            if name in headers:
                findings.append(Finding("Information Disclosure", "INFO", "服务器技术信息暴露", name))
        return findings

    @staticmethod
    def inspect_cookies(headers, url):
        findings = []
        for header in headers.getall("Set-Cookie", []):
            pair, *parts = header.split(";")
            name, separator, _ = pair.partition("=")
            if not separator or not name.strip():
                continue
            attributes = {}
            for part in parts:
                key, _, value = part.strip().partition("=")
                attributes[key.lower()] = value.strip().lower()
            required = ["httponly", "samesite"]
            if urlsplit(url).scheme == "https" or attributes.get("samesite") == "none":
                required.append("secure")
            for attribute in required:
                if attribute not in attributes:
                    findings.append(Finding("Cookie Security", "LOW", f"Cookie 缺少 {attribute}", name.strip()))
            if "samesite" in attributes and attributes["samesite"] not in {"strict", "lax", "none"}:
                findings.append(Finding("Cookie Security", "LOW", "Cookie SameSite 值无效", name.strip()))
        return findings

    @staticmethod
    def inspect_body(body):
        return [
            Finding(category, "MEDIUM", "疑似内部错误信息泄露", pattern)
            for category, patterns in SIGNATURES.items()
            for pattern in patterns if re.search(pattern, body, re.IGNORECASE)
        ]

    @staticmethod
    def inspect_reflection(body, url):
        findings = []
        seen = set()
        for name, value in parse_qsl(urlsplit(url).query):
            if name in seen or not 6 <= len(value) <= 256:
                continue
            escaped = html.escape(value, quote=True)
            if value in body or (escaped != value and escaped in body):
                seen.add(name)
                findings.append(Finding("Input Reflection", "INFO", "响应中出现原有查询参数值", name))
        return findings

    async def scan(self, session, url):
        started = time.monotonic()
        result = {
            "url": display_url(url), "status": None, "elapsed_ms": 0,
            "findings": [], "error": None, "body_truncated": False,
        }
        try:
            async with session.get(url, allow_redirects=False) as response:
                result["status"] = response.status
                findings = self.inspect_headers(response.headers, url)
                findings += self.inspect_cookies(response.headers, url)
                result["findings"] = [asdict(item) for item in findings]
                chunks = bytearray()
                async for chunk in response.content.iter_chunked(16384):
                    chunks.extend(chunk[:MAX_BODY + 1 - len(chunks)])
                    if len(chunks) > MAX_BODY:
                        result["body_truncated"] = True
                        break
                try:
                    body = chunks[:MAX_BODY].decode(response.charset or "utf-8", errors="replace")
                except LookupError:
                    body = chunks[:MAX_BODY].decode("utf-8", errors="replace")
                findings = self.inspect_body(body) + self.inspect_reflection(body, url)
                result["findings"].extend(asdict(item) for item in findings)
        except asyncio.TimeoutError:
            result["error"] = "Request timeout"
        except (aiohttp.ClientError, ValueError) as error:
            result["error"] = type(error).__name__
        finally:
            result["elapsed_ms"] = round((time.monotonic() - started) * 1000, 2)
        return result

    async def run(self, targets):
        self.results = []
        pending = iter(enumerate(targets))
        results = []
        connector = aiohttp.TCPConnector(limit=self.concurrency, limit_per_host=4)
        timeout = aiohttp.ClientTimeout(total=self.timeout, connect=min(5, self.timeout),
                                        sock_read=min(10, self.timeout))
        async with aiohttp.ClientSession(
            connector=connector, timeout=timeout, trust_env=False,
            headers={"User-Agent": "WebSecurityAudit/1.0"},
        ) as session:
            async def worker():
                for index, url in pending:
                    result = await self.scan(session, url)
                    results.append((index, result))
                    outcome = result["error"] or f"HTTP {result['status']}"
                    print(f"[{outcome}] {result['url']} findings={len(result['findings'])}")

            async with asyncio.TaskGroup() as tasks:
                for _ in range(self.concurrency):
                    tasks.create_task(worker())
        self.results = [result for _, result in sorted(results)]
        return self.results

    def write_json(self, filename):
        Path(filename).write_text(json.dumps(self.results, ensure_ascii=False, indent=2), encoding="utf-8")

    def write_html(self, filename):
        def row(values):
            return "<tr>" + "".join(f"<td>{html.escape(str(value))}</td>" for value in values) + "</tr>"

        summary = []
        findings = []
        for result in self.results:
            summary.append(row([
                result["url"], result["status"] or "—", result["elapsed_ms"],
                "是" if result["body_truncated"] else "否",
                result["error"] or "—", len(result["findings"]),
            ]))
            findings.extend(row([
                result["url"], item["severity"], item["category"], item["title"], item["evidence"],
            ]) for item in result["findings"])
        errors = sum(bool(result["error"]) for result in self.results)
        Path(filename).write_text(f"""<!DOCTYPE html>
<html lang="zh-CN"><meta charset="utf-8"><title>Web 安全审计报告</title>
<meta name="viewport" content="width=device-width,initial-scale=1">
<style>
body {{font: 16px system-ui,sans-serif; margin: 2rem; color:#172033; background:#f6f8fc}}
table {{width:100%;border-collapse:collapse;background:white}}
th,td {{text-align:left;padding:.65rem;border:1px solid #d5ddec;overflow-wrap:anywhere}}
th {{background:#e8eef8}}
</style>
<h1>Web 安全审计报告</h1>
<p>共 {len(self.results)} 个目标，{errors} 个请求失败，{len(findings)} 项发现。</p>
<p>参数反射是待复核线索。正文检查上限为 1 MiB。</p>
<h2>请求结果</h2>
<table><tr><th>URL</th><th>HTTP</th><th>耗时（ms）</th><th>正文截断</th><th>错误</th><th>发现数</th></tr>
{''.join(summary)}</table>
<h2>审计发现</h2>
<table><tr><th>URL</th><th>级别</th><th>类别</th><th>发现</th><th>证据</th></tr>
{''.join(findings)}</table></html>
""", encoding="utf-8")


async def main():
    parser = argparse.ArgumentParser(description="异步 Web 被动安全审计")
    parser.add_argument("--targets", required=True, type=Path)
    parser.add_argument("--concurrency", type=int, default=20)
    parser.add_argument("--timeout", type=int, default=15)
    parser.add_argument("--html", type=Path, default=Path("audit_report.html"))
    parser.add_argument("--json", type=Path, default=Path("audit_report.json"))
    args = parser.parse_args()
    try:
        scanner = WebAudit(args.concurrency, args.timeout)
        paths = [path.resolve() for path in (args.targets, args.html, args.json)]
        if len(set(paths)) != 3:
            raise ValueError("目标列表、HTML 和 JSON 必须使用不同文件")
        lines = args.targets.read_text(encoding="utf-8-sig").splitlines()
        targets = list(dict.fromkeys(line.strip() for line in lines
                                     if line.strip() and not line.lstrip().startswith("#")))
        if not targets:
            raise ValueError("目标列表为空")
        invalid = sum(not scanner.validate_url(url) for url in targets)
        if invalid:
            raise ValueError(f"目标列表含 {invalid} 个无效 URL")
    except (OSError, ValueError) as error:
        parser.error(str(error))
    await scanner.run(targets)
    try:
        scanner.write_html(args.html)
        scanner.write_json(args.json)
    except OSError as error:
        parser.error(str(error))
    failures = sum(bool(result["error"]) for result in scanner.results)
    print(f"完成：{len(scanner.results)} 个目标，{failures} 个请求失败。")
    print(f"HTML: {args.html}\nJSON: {args.json}")
    return 1 if failures else 0


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
