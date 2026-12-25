import argparse
import base64
import json
import time
from concurrent.futures import ThreadPoolExecutor
from pathlib import Path
from tempfile import NamedTemporaryFile

import httpx
import yaml

from .compiler import compile_rules

OUTPUT = Path("AdGuardHome-dnslist(by cmzj).yaml")


def fetch(client, src):
    for attempt in range(4):
        try:
            data = client.get(src["url"]).raise_for_status().content
            break
        except httpx.HTTPError:
            if attempt == 3:
                raise
            time.sleep(2**attempt)
    encoding = src.get("encoding", "utf8")
    if encoding == "base64":
        data = base64.b64decode(b"".join(data.split()), validate=True)
    elif encoding != "utf8":
        raise ValueError(f"Unknown encoding {encoding}")
    return data.decode("utf-8-sig")


def verify_fallback(core, full):
    def routes(text):
        result = {}
        for line in text.splitlines():
            if not line.startswith("[/"):
                continue
            names, target = line[2:].split("/]")
            for name in names.split("/"):
                result[name] = target
        return result

    def lookup(table, name, children):
        if not children and name in table:
            return table[name]
        if not children:
            name = name.partition(".")[2]
        while name:
            target = table.get("*." + name) or table.get(name)
            if target:
                return target
            name = name.partition(".")[2]
        return "#"

    before, after = routes(core), routes(full)
    added = 0
    for name in {key.removeprefix("*.") for key in before.keys() | after.keys()}:
        for children in (False, True):
            old = lookup(before, name, children)
            new = lookup(after, name, children)
            if old != new and old != "#":
                scope = "*." + name if children else name
                raise ValueError(f"Fallback changed {scope}: {old} -> {new}")
            if not children and old != new:
                added += 1
    return added


def build(config, client, *, verify=False):
    sources = config["sources"]
    names = [s["name"] for s in sources]
    if len(names) != len(set(names)):
        raise ValueError("Duplicate source name")
    with ThreadPoolExecutor(max_workers=7) as pool:
        contents = dict(zip(names, pool.map(lambda s: fetch(client, s), sources), strict=True))
    output, report = compile_rules(config, contents)
    if verify:
        core = [src for src in sources if src.get("merge") != "fallback"]
        baseline, _ = compile_rules({**config, "sources": core}, contents)
        report["fallback_added"] = verify_fallback(baseline, output)
    return output, report


def write_atomic(path, text):
    path.parent.mkdir(parents=True, exist_ok=True)
    temp = None
    try:
        with NamedTemporaryFile(dir=path.parent, delete=False) as f:
            temp = Path(f.name)
            f.write(text.encode("utf-8"))
        temp.replace(path)
    finally:
        if temp is not None:
            temp.unlink(missing_ok=True)


def main():
    parser = argparse.ArgumentParser()
    parser.add_argument("--verify-fallback", action="store_true")
    parser.add_argument("--config", type=Path, default=Path("sources.yaml"))
    parser.add_argument("--output", type=Path, default=OUTPUT)
    parser.add_argument("--report", type=Path, default=Path("workdir/report.json"))
    args = parser.parse_args()
    config = yaml.safe_load(args.config.read_text(encoding="utf8"))
    with httpx.Client(timeout=30, follow_redirects=True) as client:
        output, report = build(config, client, verify=args.verify_fallback)
    for route, minimum in config.get("min_output", {}).items():
        if report[route] < minimum:
            raise ValueError(
                f"{route}: expected at least {minimum} output entries, got {report[route]}"
            )
    for name, stats in report["sources"].items():
        print(name, dict(stats))
    print("Conflicts:", len(report["conflicts"]))
    print("Output:", {k: v for k, v in report.items() if isinstance(v, int)})
    write_atomic(args.report, json.dumps(report, ensure_ascii=False, indent=2))
    write_atomic(args.output, output)


if __name__ == "__main__":
    main()
