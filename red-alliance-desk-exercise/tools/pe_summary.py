"""Read-only import, export and section inventory for Windows PE files."""
import hashlib
import json
import sys
from pathlib import Path

import lief

from binary_review import entropy

raw = Path(sys.argv[1]).read_bytes()
if not raw.startswith(b"MZ"):
    raise SystemExit("样本不是 PE 文件")
pe = lief.PE.parse(raw)
if pe is None:
    raise SystemExit("PE 头解析失败")
export = pe.get_export() if pe.has_exports else None
report = {
    "sha256": hashlib.sha256(raw).hexdigest(),
    "file_entropy": round(entropy(raw), 4),
    "machine": pe.header.machine.name,
    "entry": hex(pe.entrypoint),
    "sections": [{"name": s.name, "size": len(s.content),
                  "entropy": round(entropy(s.content), 4)} for s in pe.sections],
    "imports": [{"dll": lib.name, "symbols": [
        {"ordinal": entry.ordinal} if entry.is_ordinal else {"name": entry.name}
        for entry in lib.entries]} for lib in pe.imports],
    "exports": [{"name": entry.name, "ordinal": entry.ordinal} for entry in export.entries]
    if export else [],
}
print(json.dumps(report, ensure_ascii=False, indent=2))
