"""Parse source dialects without assigning DNS routes."""

import re
from collections import Counter
from collections.abc import Iterator
from dataclasses import dataclass
from ipaddress import ip_address
from urllib.parse import urlsplit

import idna
import yaml


@dataclass(frozen=True, slots=True)
class Rule:
    domain: str
    match: str = "suffix"
    exception: bool = False
    approximate: bool = False


def normalize(value: str, allow_tld: bool) -> str:
    value = value.strip().removesuffix(".").lower()
    try:
        domain = idna.encode(value, uts46=True, std3_rules=True).decode("ascii")
    except idna.IDNAError:
        raise ValueError("invalid") from None
    if domain.endswith(".") or re.fullmatch(r"[0-9.]+", domain):
        raise ValueError("invalid-or-ip")
    if "." not in domain and not allow_tld:
        raise ValueError("single-label")
    return domain


def adblock(line: str, mode: str, autoproxy: bool) -> Rule:
    exception = line.startswith("@@")
    s = line.removeprefix("@@")
    if s.startswith("/"):
        raise ValueError("regex")
    if "$" in s or "#" in s:
        raise ValueError("modifier-or-cosmetic")
    if s.startswith(("|http://", "|https://")):
        try:
            url = urlsplit(s[1:])
            port = url.port
        except ValueError:
            raise ValueError("invalid-url") from None
        if not url.hostname or url.username is not None or "*" in url.netloc:
            raise ValueError("unsupported-url")
        if mode == "strict" or (
            mode != "permissive" and (port is not None or url.path not in ("", "/") or url.query)
        ):
            raise ValueError("url-condition")
        return Rule(url.hostname, "exact", exception, True)
    anchored = s.startswith("||")
    bounded = s.endswith("^")
    if not anchored and (not autoproxy or mode == "strict"):
        raise ValueError("unanchored")
    s = s.removeprefix("||").removesuffix("^")
    approximate = not (anchored and bounded)
    if approximate and mode == "strict":
        raise ValueError("unbounded")
    if approximate and not autoproxy and mode != "permissive":
        raise ValueError("unbounded")
    if not anchored:
        s = s.removeprefix(".")
    if mode == "permissive" and anchored and (":" in s or "/" in s):
        s = re.sub(r":\d+$", "", s.partition("/")[0])
        approximate = True
    match = "subdomain" if s.startswith("*.") else "suffix"
    s = s.removeprefix("*.")
    if "*" in s or "/" in s:
        raise ValueError("pattern-or-path")
    return Rule(s, match, exception, approximate)


def parse_line(line: str, fmt: str, mode: str) -> list[Rule]:
    if fmt in ("autoproxy", "adblock"):
        return [adblock(line, mode, fmt == "autoproxy")]
    if fmt == "clash-classical":
        kind, _, value = line.partition(",")
        match = {"DOMAIN": "exact", "DOMAIN-SUFFIX": "suffix"}.get(kind.strip().upper())
        if not match:
            raise ValueError("unsupported-clash")
        return [Rule(value, match)]
    if fmt in ("clash-domain", "clash-domain-text"):
        if line.startswith("+."):
            return [Rule(line[2:])]
        if line.startswith("."):
            return [Rule(line[1:], "subdomain")]
        return [Rule(line, "exact")]
    if fmt == "dnsmasq":
        if not line.startswith("server=/") or line.count("/") < 2 or not line.split("/")[-1]:
            raise ValueError("unsupported-dnsmasq")
        return [
            Rule(d[2:], "subdomain") if d.startswith("*.") else Rule(d.removeprefix("."))
            for d in line.split("/")[1:-1]
        ]
    if fmt == "hosts":
        address, *names = line.partition("#")[0].split()
        try:
            ip_address(address)
        except ValueError:
            raise ValueError("invalid-address") from None
        return [Rule(d, "exact") for d in names]
    if fmt == "plain":
        return [Rule(line)]
    raise KeyError(f"Unknown format {fmt}")


def parse(
    text: str, fmt: str, stats: Counter, mode: str = "balanced", allow_tld: bool = False
) -> Iterator[tuple[int, Rule]]:
    if mode not in ("strict", "balanced", "permissive"):
        raise ValueError(f"Unknown mode {mode}")
    if fmt in ("clash-classical", "clash-domain"):
        data = yaml.safe_load(text)
        if not isinstance(data, dict) or not isinstance(data.get("payload"), list):
            raise ValueError("Expected Clash payload list")
        lines = data["payload"]
    else:
        lines = text.splitlines()
    for number, raw in enumerate(lines, 1):
        if not isinstance(raw, str):
            stats["invalid-item"] += 1
            continue
        line = raw.strip()
        if not line or line.startswith(("!", "#", "[")):
            continue
        try:
            rules = parse_line(line, fmt, mode)
        except ValueError as e:
            stats[str(e)] += 1
            continue
        for rule in rules:
            try:
                domain = normalize(rule.domain, allow_tld)
            except ValueError as e:
                stats[str(e)] += 1
                continue
            stats["accepted"] += 1
            if rule.approximate:
                stats["approximate"] += 1
            yield number, Rule(domain, rule.match, rule.exception, rule.approximate)
