import json
import os
import sys
from asset_inventory import AssetInventory

provider, cidr, filename = sys.argv[1:]
client = AssetInventory(cidr)
variable = {"shodan": "SHODAN_API_KEY", "fofa": "FOFA_API_KEY"}[provider]
key = os.environ.get(variable)
if not key:
    raise SystemExit(f"缺少环境变量 {variable}")
with open(filename, "w", encoding="utf-8") as output:
    for page, rows in getattr(client, f"{provider}_pages")(key):
        for row in rows:
            print(json.dumps(row, ensure_ascii=False), file=output)
        print(f"第 {page} 页，{len(rows)} 条记录", flush=True)
