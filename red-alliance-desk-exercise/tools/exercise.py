"""Replay built-in exercise fixtures. This module performs no network or file discovery."""
import ipaddress
import json
import sys
import time
from pathlib import Path
from urllib.parse import urlsplit


class RedTeamMaster:
    def __init__(self, scenario):
        self.network = ipaddress.ip_network(scenario["cidr"].strip(), strict=True)
        self.urls = list(dict.fromkeys(
            url.strip() for url in scenario["urls"].splitlines() if url.strip()
        ))
        if not 1 <= len(self.urls) <= 25:
            raise ValueError("请输入 1 到 25 个演练 URL")
        for url in self.urls:
            parsed = urlsplit(url)
            if (parsed.scheme not in ("http", "https") or not parsed.hostname
                    or parsed.username is not None or parsed.password is not None
                    or parsed.port == 0 or any(c.isspace() for c in url)):
                raise ValueError("URL 必须是无凭据的 HTTP 或 HTTPS 地址")
        self.label = scenario["fixture_label"].strip()
        if not self.label or len(self.label) > 160 or not self.label.isprintable():
            raise ValueError("请输入有效的模拟文件路径标签")

    def run(self, output):
        print("[演练夹具] 开始回放。输入地址仅用于标注。", flush=True)
        time.sleep(0.65)
        print(f"[资产夹具] 场景网段 {self.network}。预置记录为 HTTP/80、HTTPS/443。", flush=True)
        time.sleep(0.65)
        print(f"[Web 夹具] 已载入 {len(self.urls)} 个场景 URL。预置发现为缺少 CSP。", flush=True)
        time.sleep(0.65)
        print("[PE 夹具] 已载入预置报告。203.0.113.15 为文档示例地址。", flush=True)
        report = {
            "mode": "fixture_replay",
            "scope": str(self.network),
            "scenario_urls": self.urls,
            "fixture_label": self.label,
            "assets": [{"port": 80}, {"port": 443}],
            "web_findings": [{"header": "Content-Security-Policy", "status": "missing"}],
            "pe_candidates": [{"type": "ipv4", "value": "203.0.113.15"}],
        }
        output.write_text(json.dumps(report, ensure_ascii=False, indent=2), encoding="utf-8")
        print("[演练夹具] 回放完成，报告已生成。", flush=True)


if __name__ == "__main__":
    try:
        scenario = json.loads(Path(sys.argv[1]).read_text(encoding="utf-8"))
        RedTeamMaster(scenario).run(Path("report.json"))
    except (OSError, TypeError, ValueError, KeyError) as error:
        raise SystemExit(f"演练配置无效：{error}") from None
