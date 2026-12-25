from collections import Counter, defaultdict
from dataclasses import dataclass

from .parsers import parse

LAYERS = {"fallback": 0, "normal": 1, "override": 2}


@dataclass(frozen=True, slots=True)
class Choice:
    target: str
    priority: int
    source: str
    line: int
    layer: int


def compile_rules(config, contents):
    upstreams = config["upstreams"]
    tie = config["tie_break"]
    if (
        tie not in upstreams
        or set(upstreams) != {"direct", "proxy"}
        or len(set(upstreams.values())) != 2
    ):
        raise ValueError("Expected two distinct upstreams and a valid tie_break")

    def rank(c):
        return c.layer, c.priority, c.target == tie

    choices = defaultdict(dict)
    report = {"sources": {}, "conflicts": []}
    for src in config["sources"]:
        name = src["name"]
        merge = src.get("merge", "normal")
        if merge not in LAYERS:
            raise ValueError(f"{name}: unknown merge mode {merge}")
        stats = Counter()
        report["sources"][name] = stats
        seen = set()
        for line, rule in parse(
            contents[name],
            src["format"],
            stats,
            src.get("mode", config["mode"]),
            src.get("allow_tld", False),
        ):
            target = src["exception_target"] if rule.exception else src["target"]
            if target not in upstreams:
                raise ValueError(f"{name}: unknown target {target}")
            priority = src["priority"]
            if rule.exception:
                priority = src.get("exception_priority", priority)
            new = Choice(target, priority, name, line, LAYERS[merge])
            seen.add((rule.domain, rule.match))
            group = choices[rule.domain]
            # Suffix rules apply to both the host and its descendants.
            for scope in ("exact", "subdomain") if rule.match == "suffix" else (rule.match,):
                old = group.get(scope)
                if old is None:
                    group[scope] = new
                    continue

                winner = max(old, new, key=rank)
                if old.target != target:
                    report["conflicts"].append(
                        {
                            "domain": rule.domain,
                            "scope": scope,
                            "first": f"{old.source}:{old.line}",
                            "second": f"{name}:{line}",
                            "winner": winner.target,
                        }
                    )
                group[scope] = winner
        stats["unique"] = len(seen)
        if len(seen) < max(1, src.get("min_rules", 1)):
            raise ValueError(f"{name}: too few unique rules ({len(seen)}), {stats}")
    resolve_inheritance(choices, report)
    return render(choices, upstreams, report, config.get("default_target", "proxy")), report


def resolve_inheritance(choices, report):
    # Resolve ancestors first. Only a suffix can govern a descendant.
    for domain in sorted(choices, key=lambda d: d.count(".")):
        parent = domain.partition(".")[2]
        while parent:
            inherited = choices.get(parent, {}).get("subdomain")
            if inherited:
                group = choices[domain]
                for scope, local in group.items():
                    if inherited.layer > local.layer:
                        group[scope] = inherited
                        report["sources"][local.source]["shadowed_scopes"] += 1
                break
            parent = parent.partition(".")[2]


def render(choices, upstreams, report, default_target):
    groups = defaultdict(list)
    for domain, group in choices.items():
        parent = domain.partition(".")[2]
        inherited = None
        while parent:
            if fallback := choices.get(parent, {}).get("subdomain"):
                inherited = fallback.target
                break
            parent = parent.partition(".")[2]
        host = group["exact"].target if "exact" in group else inherited
        children = group["subdomain"].target if "subdomain" in group else inherited
        if host == children == inherited:
            continue
        if host is not None:
            groups[host].append(domain)
        if children != host:
            groups[children].append("*." + domain)
    lines = [upstreams[default_target]]
    for target, address in [*upstreams.items(), (None, "#")]:
        names = sorted(groups[target])
        if target and not names:
            raise ValueError(f"Empty route: {target}")
        report[target or "default"] = len(names)
        for i in range(0, len(names), 200):
            lines.append("[/" + "/".join(names[i : i + 200]) + "/]" + address)
    return "\n".join(lines) + "\n"
