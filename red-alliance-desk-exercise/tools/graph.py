"""Import an organization inventory into Neo4j and export ECharts graph data."""
import argparse
import asyncio
import ipaddress
import json
import os
import re
from pathlib import Path

import aiohttp
from neo4j import AsyncGraphDatabase

DOMAIN = re.compile(r"(?=.{1,253}$)(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+[a-z]{2,63}$")
REPO = re.compile(r"[A-Za-z0-9_.-]+/[A-Za-z0-9_.-]+")
SHA = re.compile(r"[0-9a-f]{40}")
RDAP = {
    "com": "https://rdap.verisign.com/com/v1/domain/",
    "net": "https://rdap.verisign.com/net/v1/domain/",
    "org": "https://rdap.publicinterestregistry.org/rdap/domain/",
}
DATE_PREFIX = re.compile(r"\d{4}-\d{2}-\d{2}")


class Inventory:
    def __init__(self, name):
        self.nodes = {}
        self.links = {}
        self.errors = []
        self.org = self.node("组织", name)

    def node(self, category, name):
        key = f"{category}:{name}"
        self.nodes[key] = {"id": key, "name": name, "kind": category}
        return key

    def link(self, source, target, relation, evidence):
        key = (source, target, relation, evidence)
        self.links[key] = dict(zip(("source", "target", "name", "evidence"), key))

    def export(self):
        categories = sorted({node["kind"] for node in self.nodes.values()})
        return {
            "categories": [{"name": name} for name in categories],
            "nodes": [{**node, "category": categories.index(node["kind"])}
                      for node in self.nodes.values()],
            "links": list(self.links.values()),
            "errors": self.errors,
        }


class Collector:
    def __init__(self, session):
        self.session = session
        self.limit = asyncio.Semaphore(4)

    async def fetch(self, url, *, headers=None, params=None):
        async with self.limit, self.session.get(
            url, headers=headers, params=params, allow_redirects=False,
        ) as response:
            if response.status != 200:
                raise ValueError(f"HTTP {response.status}")
            body = bytearray()
            async for chunk in response.content.iter_chunked(65536):
                body.extend(chunk)
                if len(body) > 4 * 1024 * 1024:
                    raise ValueError("响应超过 4 MiB")
            return json.loads(body)

    async def domain(self, graph, domain):
        key = graph.node("域名", domain)
        graph.link(graph.org, key, "库存登记", "manifest")
        data = await self.fetch("https://dns.google/resolve",
                                params={"name": domain, "type": "A"})
        if not isinstance(data, dict) or data.get("Status") not in (0, 3):
            raise ValueError("DNS 响应异常")
        for answer in data.get("Answer", []):
            if answer.get("type") == 1:
                ip = str(ipaddress.IPv4Address(answer["data"]))
                graph.link(key, graph.node("IP", ip), "DNS A", "Google Public DNS")

    async def registration(self, graph, domain):
        endpoint = RDAP.get(domain.rsplit(".", 1)[1])
        if endpoint is None:
            return
        url = endpoint + domain
        data = await self.fetch(url, headers={"Accept": "application/rdap+json"})
        if not isinstance(data, dict):
            raise ValueError("RDAP 响应异常")
        key = graph.node("域名", domain)
        for event in data.get("events", []):
            if not isinstance(event, dict):
                continue
            action = event.get("eventAction")
            date = event.get("eventDate")
            if (action in ("registration", "expiration", "last changed")
                    and isinstance(date, str) and DATE_PREFIX.match(date)):
                graph.link(key, graph.node("登记日期", date[:10]), action, url)

    async def repository(self, graph, repo):
        key = graph.node("仓库", repo)
        graph.link(graph.org, key, "库存登记", "manifest")
        headers = {"Accept": "application/vnd.github+json"}
        if token := os.environ.get("GITHUB_TOKEN"):
            headers["Authorization"] = f"Bearer {token}"
        url = f"https://api.github.com/repos/{repo}/commits"
        data = await self.fetch(url, headers=headers, params={"per_page": 20})
        if not isinstance(data, list):
            raise ValueError("GitHub 响应异常")
        for item in data:
            sha = item.get("sha", "")
            if SHA.fullmatch(sha):
                node = graph.node("提交", f"{repo}@{sha[:12]}")
                graph.link(key, node, "包含提交", f"https://github.com/{repo}/commit/{sha}")


async def store(graph):
    async with AsyncGraphDatabase.driver(
        os.environ["NEO4J_URI"], auth=(os.environ.get("NEO4J_USER", "neo4j"), os.environ["NEO4J_PASSWORD"])
    ) as driver, driver.session(database=os.environ.get("NEO4J_DATABASE", "neo4j")) as session:
        result = await session.run("CREATE CONSTRAINT alliance_asset_id IF NOT EXISTS "
                                   "FOR (n:AllianceAsset) REQUIRE n.id IS UNIQUE")
        await result.consume()

        async def write(tx):
            result = await tx.run(
                "UNWIND $nodes AS row MERGE (n:AllianceAsset {id:row.id}) "
                "SET n.name=row.name,n.kind=row.kind", nodes=graph["nodes"],
            )
            await result.consume()
            result = await tx.run(
                "UNWIND $links AS row MATCH (a:AllianceAsset {id:row.source}),"
                "(b:AllianceAsset {id:row.target}) "
                "MERGE (a)-[:OBSERVED {name:row.name,evidence:row.evidence}]->(b)",
                links=graph["links"],
            )
            await result.consume()

        await session.execute_write(write)


async def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("manifest", type=Path)
    parser.add_argument("--output", type=Path, default=Path("graph.json"))
    parser.add_argument("--neo4j", action="store_true")
    args = parser.parse_args()
    if args.manifest.resolve() == args.output.resolve():
        parser.error("输出文件不能覆盖清单")
    manifest = json.loads(args.manifest.read_text(encoding="utf-8"))
    graph = Inventory(manifest["organization"])
    domains = sorted(set(manifest.get("domains", [])))
    repos = sorted(set(manifest.get("repositories", [])))
    if any(not DOMAIN.fullmatch(item) for item in domains) or any(
        not REPO.fullmatch(item) or any(part in {".", ".."} for part in item.split("/"))
        for item in repos
    ):
        parser.error("清单中存在无效的域名或仓库")
    for label in manifest.get("official_channels", []):
        graph.link(graph.org, graph.node("官方渠道", label), "库存登记", "manifest")

    async with aiohttp.ClientSession(timeout=aiohttp.ClientTimeout(total=15)) as session:
        collector = Collector(session)
        identifiers = domains + [f"RDAP {domain}" for domain in domains] + repos
        outcomes = await asyncio.gather(
            *(collector.domain(graph, name) for name in domains),
            *(collector.registration(graph, name) for name in domains),
            *(collector.repository(graph, name) for name in repos),
            return_exceptions=True,
        )
    graph.errors = [{"asset": name, "error": type(outcome).__name__}
                    for name, outcome in zip(identifiers, outcomes) if isinstance(outcome, Exception)]
    data = graph.export()
    args.output.write_text(json.dumps(data, ensure_ascii=False, indent=2), encoding="utf-8")
    if args.neo4j:
        await store(data)
    print(f"{len(data['nodes'])} 个节点，{len(data['links'])} 条边，{len(data['errors'])} 个来源失败")
    return bool(data["errors"])


if __name__ == "__main__":
    raise SystemExit(asyncio.run(main()))
