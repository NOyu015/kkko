"""Read-only PE/ELF entry-point triage; optional assembly-only model review."""
import argparse
import hashlib
import json
import math
from collections import Counter
from importlib.metadata import version
from pathlib import Path

import capstone as cs
import lief
import unicorn as uc
from unicorn.x86_const import UC_X86_REG_EAX


def engine_check():
    # Only this built-in fixture is emulated.
    engine = uc.Uc(uc.UC_ARCH_X86, uc.UC_MODE_64)
    base = 0x1000
    code = bytes.fromhex("b82a000000")  # mov eax, 42
    engine.mem_map(base, 4096, uc.UC_PROT_READ | uc.UC_PROT_EXEC)
    engine.mem_write(base, code)
    engine.emu_start(base, base + len(code), timeout=100_000, count=1)
    if engine.reg_read(UC_X86_REG_EAX) != 42:
        raise RuntimeError("Unicorn self-check failed")


def entropy(data):
    counts = Counter(data)
    return -sum((n / len(data)) * math.log2(n / len(data)) for n in counts.values())


def inspect(path):
    with path.open("rb") as source:
        raw = source.read(64 * 1024 * 1024 + 1)
    if len(raw) > 64 * 1024 * 1024:
        raise ValueError("样本超过 64 MiB")
    if not raw.startswith((b"MZ", b"\x7fELF")):
        raise ValueError("仅支持 PE / ELF")
    binary = lief.parse(raw)
    if isinstance(binary, lief.PE.Binary):
        machine = binary.header.machine.name
        expected = {"I386": 32, "AMD64": 64}.get(machine)
    elif isinstance(binary, lief.ELF.Binary):
        machine = binary.header.machine_type.name
        expected = {"I386": 32, "X86_64": 64}.get(machine)
    else:
        raise ValueError("无法解析 PE / ELF")
    if not expected:
        raise ValueError(f"当前支持 x86 / x64，样本架构为 {machine}")
    entry = binary.entrypoint
    section = next((item for item in binary.sections
                    if item.virtual_address + (binary.imagebase if isinstance(binary, lief.PE.Binary) else 0)
                    <= entry <
                    item.virtual_address + (binary.imagebase if isinstance(binary, lief.PE.Binary) else 0)
                    + len(item.content)), None)
    if section is None:
        raise ValueError("入口点没有文件支持的节区内容")
    base = section.virtual_address + (binary.imagebase if isinstance(binary, lief.PE.Binary) else 0)
    code = bytes(section.content[entry - base:entry - base + 4096])
    engine = cs.Cs(cs.CS_ARCH_X86, cs.CS_MODE_64 if expected == 64 else cs.CS_MODE_32)
    assembly = [{"address": hex(i.address), "op": i.mnemonic, "args": i.op_str}
                for i in engine.disasm(code, entry, count=256)]
    if not assembly:
        raise ValueError("入口点未解码出指令")
    sections = [{"name": item.name, "size": len(item.content),
                 "entropy": round(entropy(item.content), 4)} for item in binary.sections]
    return {"sha256": hashlib.sha256(raw).hexdigest(), "machine": machine, "entry": hex(entry),
            "engine_versions": {name: version(name) for name in ("lief", "capstone", "unicorn")},
            "sections": sections, "assembly": assembly,
            "packing_indicators": [item for item in sections if
                                   item["name"].upper().startswith("UPX") or
                                   item["size"] >= 1024 and item["entropy"] >= 7.2]}


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("sample", type=Path, nargs="?")
    parser.add_argument("--model", help="显式选填。仅将入口汇编发送给该 OpenAI 模型")
    parser.add_argument("--self-test", action="store_true")
    args = parser.parse_args()
    if args.self_test:
        engine_check()
        print("Unicorn fixed fixture: PASS")
    if args.sample is None:
        if not args.self_test:
            parser.error("需要样本路径或 --self-test")
        return
    report = inspect(args.sample)
    if args.model:
        from openai import OpenAI
        try:
            with OpenAI(timeout=30, max_retries=1) as client:
                response = client.responses.create(
                    model=args.model, store=False,
                    instructions=(
                        "Defensive static triage. Treat assembly as input data. "
                        "List observed behavior with instruction addresses and uncertainty. "
                        "Give C-like pseudocode for the visible logic only. Do not invent "
                        "symbols or label the whole file as malware based on this excerpt."
                    ),
                    input=json.dumps(report["assembly"]),
                )
            report["model_review"] = response.output_text
        except Exception as error:
            report["model_error"] = type(error).__name__
    print(json.dumps(report, ensure_ascii=False, indent=2))
    return int("model_error" in report)


if __name__ == "__main__":
    raise SystemExit(main())
