"""Monitor public GitHub advisories and RSS/Atom titles, with a persistent outbox."""
import asyncio
import json
import os
import sqlite3
import sys
from pathlib import Path
from urllib.parse import urlsplit

import aiohttp
from defusedxml import ElementTree

GITHUB = "https://api.github.com/advisories?type=reviewed&per_page=50&sort=published&direction=desc"
ATOM = "{http://www.w3.org/2005/Atom}"


def https(value):
    url = urlsplit(value)
    return url.scheme == "https" and url.hostname and url.username is None and url.password is None


async def request(session, url, **options):
    method = options.pop("method", "GET")
    for attempt in range(3):
        delay = 2 ** attempt
        try:
            async with session.request(method, url, allow_redirects=False, **options) as response:
                if response.status == 429:
                    header = response.headers.get("Retry-After", "")
                    delay = max(delay, int(header)) if header.isdecimal() else delay
                    raise OSError("rate limit")
                if response.status >= 500:
                    raise OSError("upstream unavailable")
                if response.status != 200:
                    raise ValueError(f"HTTP {response.status}")
                body = bytearray()
                async for chunk in response.content.iter_chunked(65536):
                    body.extend(chunk)
                    if len(body) > 4 * 1024 * 1024:
                        raise ValueError("响应超过 4 MiB")
                return bytes(body)
        except (aiohttp.ClientError, OSError, TimeoutError):
            if attempt == 2:
                raise ValueError("请求重试耗尽") from None
            await asyncio.sleep(delay)


async def collect(session, source):
    headers = {"Accept": "application/vnd.github+json"} if source == GITHUB else {}
    if source == GITHUB and (token := os.getenv("GITHUB_TOKEN")):
        headers["Authorization"] = f"Bearer {token}"
    body = await request(session, source, headers=headers)
    if source == GITHUB:
        return [(row["ghsa_id"], f'{row.get("cve_id") or row["ghsa_id"]} {row.get("summary", "")}',
                 row["html_url"]) for row in json.loads(body) if https(row["html_url"])]
    root = ElementTree.fromstring(body)
    if root.tag == "rss":
        return [(item.findtext("guid") or link, item.findtext("title") or link, link)
                for item in root.findall("./channel/item") if https(link := item.findtext("link") or "")]
    if root.tag == ATOM + "feed":
        rows = []
        for item in root.findall(ATOM + "entry"):
            link = next((part.get("href", "") for part in item.findall(ATOM + "link")
                         if part.get("rel", "alternate") == "alternate"), "")
            if https(link):
                rows.append((item.findtext(ATOM + "id") or link, item.findtext(ATOM + "title") or link, link))
        return rows
    raise ValueError("仅支持 RSS 或 Atom")


async def main():
    output = Path(sys.argv[1])
    loop = "--watch" in sys.argv[2:]
    feeds = [url.strip() for url in os.getenv("ALLIANCE_FEEDS", "").splitlines() if url.strip()]
    if any(not https(url) for url in feeds):
        raise SystemExit("ALLIANCE_FEEDS 需要 HTTPS 订阅地址")
    bot, chat = os.getenv("TELEGRAM_BOT_TOKEN"), os.getenv("TELEGRAM_CHAT_ID")
    db = sqlite3.connect(os.getenv("ALLIANCE_INTEL_DB", str(Path(__file__).resolve().parents[1] / "intel.sqlite3")))
    try:
        db.executescript("""
        CREATE TABLE IF NOT EXISTS sources (url TEXT PRIMARY KEY);
        CREATE TABLE IF NOT EXISTS items (source TEXT, key TEXT, title TEXT, url TEXT, sent INTEGER,
            PRIMARY KEY (source,key));
        """)
        async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=20),
                                         headers={"User-Agent": "AllianceDesk"}) as session:
            while True:
                result = []
                for source in dict.fromkeys([GITHUB, *feeds]):
                    try:
                        rows = await collect(session, source)
                        with db:
                            baseline = db.execute("INSERT OR IGNORE INTO sources VALUES (?)", (source,)).rowcount
                            db.executemany("INSERT OR IGNORE INTO items VALUES (?,?,?,?,?)",
                                           [(source, key, title, url, baseline) for key, title, url in rows])
                        result.extend(dict(source=source, id=key, title=title, url=url)
                                      for key, title, url in rows)
                    except Exception as error:
                        print(f"来源失败：{type(error).__name__}", flush=True)
                output.write_text(json.dumps(result, ensure_ascii=False, indent=2), encoding="utf-8")
                print(f"已记录 {len(result)} 条公告或帖子", flush=True)
                if loop and bot and chat:
                    for source, key, title, url in db.execute(
                        "SELECT source,key,title,url FROM items WHERE sent=0 LIMIT 30"
                    ).fetchall():
                        try:
                            payload = await request(session, f"https://api.telegram.org/bot{bot}/sendMessage",
                                                    method="POST", json={"chat_id": chat, "text": f"{title[:800]}\n{url}"})
                            if json.loads(payload).get("ok") is not True:
                                raise ValueError("未确认")
                        except ValueError:
                            print("Telegram 未确认，通知保留在队列", flush=True)
                            break
                        with db:
                            db.execute("UPDATE items SET sent=1 WHERE source=? AND key=?", (source, key))
                        await asyncio.sleep(1)
                if not loop:
                    return int(not result)
                await asyncio.sleep(300)
    finally:
        db.close()


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
