import base64
import hashlib
import ipaddress
import json
import os
import queue
import threading
import tkinter as tk
from pathlib import Path
from tkinter import filedialog, font, ttk
from tkinter.scrolledtext import ScrolledText
from urllib.error import HTTPError, URLError
from urllib.parse import urlencode
from urllib.request import HTTPRedirectHandler, Request, build_opener


class NoRedirect(HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class AssetInventory:
    SHODAN_URL = "https://api.shodan.io/shodan/host/search"
    FOFA_URL = "https://fofa.info/api/v1/search/next"

    def __init__(self, cidr):
        self.network = ipaddress.ip_network(cidr, strict=True)
        if self.network.prefixlen == 0:
            raise ValueError("请输入具体资产网段。")
        self.opener = build_opener(NoRedirect())

    def request(self, endpoint, params):
        url = f"{endpoint}?{urlencode(params)}"
        try:
            request = Request(url, headers={"Accept": "application/json"})
            with self.opener.open(request, timeout=20) as response:
                data = json.load(response)
        except HTTPError as error:
            raise RuntimeError(f"API 返回 HTTP {error.code}。请检查权限、额度或请求频率。") from None
        except (URLError, TimeoutError, OSError):
            raise RuntimeError("API 连接失败或超时。") from None
        except ValueError:
            raise RuntimeError("API 未返回有效 JSON。") from None
        if not isinstance(data, dict):
            raise RuntimeError("API 响应格式异常。")
        if data.get("error"):
            raise RuntimeError("API 拒绝查询。请检查密钥、账户套餐和剩余额度。")
        return data

    def record(self, provider, address, port):
        try:
            ip = ipaddress.ip_address(address)
            valid = ip in self.network
            port = int(port)
        except (TypeError, ValueError):
            raise RuntimeError(f"{provider} 返回了无效的 IP 或端口。") from None
        if not valid or not 1 <= port <= 65535:
            raise RuntimeError(f"{provider} 返回了超出查询范围的记录或无效端口。")
        return {"source": provider, "ip": str(ip), "port": port}

    def shodan_pages(self, key):
        page = 1
        fetched = 0
        fingerprints = set()
        while True:
            data = self.request(self.SHODAN_URL, {
                "key": key, "query": f"net:{self.network}", "page": page,
            })
            matches, total = data.get("matches"), data.get("total")
            if not isinstance(matches, list) or type(total) is not int or total < 0:
                raise RuntimeError("Shodan 分页响应格式异常。")
            if not matches:
                if fetched < total:
                    raise RuntimeError("Shodan 提前返回空页，结果可能受套餐或索引变化限制。")
                return
            fingerprint = hashlib.sha256(json.dumps(matches, sort_keys=True).encode()).digest()
            if fingerprint in fingerprints:
                raise RuntimeError("Shodan 返回重复页面，分页中止。")
            fingerprints.add(fingerprint)
            rows = [self.record("Shodan", row["ip_str"], row["port"]) for row in matches]
            yield page, rows
            fetched += len(matches)
            if fetched >= total:
                return
            page += 1

    def fofa_pages(self, key):
        query = base64.b64encode(f'ip="{self.network}"'.encode()).decode()
        params = {"key": key, "qbase64": query, "size": 100, "fields": "ip,port"}
        seen = set()
        page = 1
        while True:
            data = self.request(self.FOFA_URL, params)
            matches = data.get("results")
            if not isinstance(matches, list):
                raise RuntimeError("FOFA 分页响应格式异常。")
            if matches:
                yield page, [self.record("FOFA", ip, port) for ip, port in matches]
            cursor = data.get("next")
            if not cursor:
                return
            if not isinstance(cursor, str) or cursor in seen:
                raise RuntimeError("FOFA 游标无效或重复，分页中止。")
            seen.add(cursor)
            params["next"] = cursor
            page += 1


class InventoryWindow:
    def __init__(self, root):
        self.root = root
        self.events = queue.Queue()
        self.running = False
        root.title("公网资产清单")
        root.geometry("680x390")
        root.protocol("WM_DELETE_WINDOW", self.close)

        form = ttk.Frame(root, padding=12)
        form.pack(fill="x")
        ttk.Label(form, text="自有资产网段（CIDR）").grid(row=0, column=0, sticky="w")
        self.cidr = ttk.Entry(form)
        self.cidr.grid(row=0, column=1, sticky="ew", padx=8)
        ttk.Label(form, text="数据源").grid(row=1, column=0, sticky="w")
        self.provider = ttk.Combobox(form, values=("Shodan", "FOFA"), state="readonly")
        self.provider.current(0)
        self.provider.grid(row=1, column=1, sticky="ew", padx=8, pady=6)
        form.columnconfigure(1, weight=1)
        self.button = ttk.Button(form, text="开始查询", command=self.start)
        self.button.grid(row=2, column=1, sticky="w", padx=8)
        self.output = ScrolledText(root, state="disabled", wrap="word")
        self.output.pack(fill="both", expand=True, padx=12, pady=(0, 12))
        root.after(75, self.drain_events)

    def start(self):
        try:
            client = AssetInventory(self.cidr.get().strip())
        except ValueError as error:
            self.log(str(error))
            return
        provider = self.provider.get()
        variable = {"Shodan": "SHODAN_API_KEY", "FOFA": "FOFA_API_KEY"}[provider]
        key = os.environ.get(variable, "").strip()
        if not key:
            self.log(f"请先设置环境变量 {variable}，再重新启动工具。")
            return
        filename = filedialog.asksaveasfilename(
            defaultextension=".jsonl", filetypes=[("JSON Lines", "*.jsonl")],
        )
        if not filename:
            return
        self.running = True
        self.button.state(["disabled"])
        self.log(f"开始查询 {provider}：{client.network}")
        threading.Thread(
            target=self.export, args=(client, provider, key, Path(filename)), daemon=False,
        ).start()

    def export(self, client, provider, key, filename):
        partial = filename.with_name(filename.name + ".partial")
        count = 0
        try:
            pages = client.shodan_pages if provider == "Shodan" else client.fofa_pages
            with partial.open("x", encoding="utf-8") as output:
                for page, rows in pages(key):
                    for row in rows:
                        output.write(json.dumps(row, ensure_ascii=False) + "\n")
                    count += len(rows)
                    self.events.put(f"第 {page} 页：{len(rows)} 条，累计 {count} 条。")
            partial.replace(filename)
            self.events.put(f"查询完成，共导出 {count} 条：{filename}")
        except (KeyError, TypeError, ValueError):
            self.events.put(f"查询失败：响应数据格式异常。已写入 {count} 条。")
        except (OSError, RuntimeError) as error:
            self.events.put(f"查询失败：{error} 已写入 {count} 条。")
        finally:
            self.events.put(None)

    def drain_events(self):
        try:
            while True:
                message = self.events.get_nowait()
                if message is None:
                    self.running = False
                    self.button.state(["!disabled"])
                else:
                    self.log(message)
        except queue.Empty:
            self.root.after(75, self.drain_events)

    def log(self, text):
        self.output.configure(state="normal")
        self.output.insert("end", text + "\n")
        self.output.see("end")
        self.output.configure(state="disabled")

    def close(self):
        if self.running:
            self.log("查询仍在执行，请等待写入完成。")
        else:
            self.root.destroy()


if __name__ == "__main__":
    root = tk.Tk()
    if root.tk.call("tk", "windowingsystem") == "x11":
        installed = set(font.families(root))
        for family in ("Noto Sans CJK SC", "WenQuanYi Zen Hei"):
            if family in installed:
                for name in ("TkDefaultFont", "TkTextFont", "TkFixedFont"):
                    font.nametofont(name, root).configure(family=family)
                break
    InventoryWindow(root)
    root.mainloop()
