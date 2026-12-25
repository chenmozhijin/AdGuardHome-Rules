import base64
from collections import Counter
from pathlib import Path

import httpx
import pytest
import yaml

from agh_rules.__main__ import build, verify_fallback, write_atomic
from agh_rules.compiler import compile_rules
from agh_rules.parsers import Rule, parse


@pytest.mark.parametrize(
    "fmt,line,expected",
    [
        ("plain", "BÜCHER.de.", Rule("xn--bcher-kva.de")),
        ("adblock", "@@||www.gov.tw^", Rule("www.gov.tw", "suffix", True)),
        ("autoproxy", "||blogjav.net", Rule("blogjav.net", approximate=True)),
        ("autoproxy", "www.aolnews.com", Rule("www.aolnews.com", approximate=True)),
        ("autoproxy", "|http://img.dlsite.jp/", Rule("img.dlsite.jp", "exact", False, True)),
        ("autoproxy", "||*.example.com^", Rule("example.com", "subdomain")),
        ("clash-domain", "payload: ['+.example.com']", Rule("example.com")),
        (
            "clash-classical",
            'payload: ["DOMAIN,download.visualstudio.microsoft.com"]',
            Rule("download.visualstudio.microsoft.com", "exact"),
        ),
        ("hosts", "::1 host.test # local", Rule("host.test", "exact")),
        ("dnsmasq", "server=/example.org/1.1.1.1", Rule("example.org")),
    ],
)
def test_formats(fmt, line, expected):
    assert list(parse(line, fmt, Counter())) == [(1, expected)]


@pytest.mark.parametrize(
    "line",
    [
        "@@",
        "|",
        "||",
        "@@|",
        "||goog",
        "||a..com",
        "||192.0.2.1",
        "||xn--yt8h.la",
        "||a.com^$third-party",
        "/foo/",
        "||cdn*.test.org",
        "|https://a.com/path",
        "||a.com:443^",
        "||addons.mozilla.org/*-*/firefox/addon/ublock-origin/*",
    ],
)
def test_skip(line):
    stats = Counter()
    assert not list(parse(line, "autoproxy", stats)) and stats.total() == 1


def test_modes():
    assert not list(parse("||a.test", "autoproxy", Counter(), "strict"))
    assert list(parse("||a.test:443^", "autoproxy", Counter(), "permissive")) == [
        (1, Rule("a.test", approximate=True))
    ]


def fixture():
    return {
        "upstreams": {"direct": "D", "proxy": "P"},
        "mode": "balanced",
        "tie_break": "direct",
        "sources": [
            {
                "name": "cn",
                "format": "dnsmasq",
                "target": "direct",
                "priority": 50,
                "allow_tld": True,
            },
            {"name": "custom", "format": "clash-classical", "target": "proxy", "priority": 100},
            {
                "name": "list",
                "format": "autoproxy",
                "target": "proxy",
                "exception_target": "direct",
                "priority": 50,
                "exception_priority": 80,
            },
        ],
    }


def test_routes():
    config = fixture()
    inputs = {
        "cn": "server=/cn/a.test/1.1.1.1",
        "custom": """payload:
 - DOMAIN-SUFFIX,googleapis.cn
 - DOMAIN,download.visualstudio.a.test
 - DOMAIN,alone.test
""",
        "list": "||a.test\n||google.com\n@@||adservice.google.com\n||maps.google.com\n||alone2.test",
    }
    output, report = compile_rules(config, inputs)
    config["sources"].reverse()
    assert compile_rules(config, inputs)[0] == output
    assert report["conflicts"]
    assert output.splitlines() == [
        "P",
        "[/*.download.visualstudio.a.test/a.test/adservice.google.com/cn/]D",
        "[/alone.test/alone2.test/download.visualstudio.a.test/google.com/googleapis.cn/]P",
        "[/*.alone.test/]#",
    ]


def test_configured_sources():
    config = yaml.safe_load(Path("sources.yaml").read_text(encoding="utf8"))
    responses = {}
    for i, s in enumerate(config["sources"]):
        s["min_rules"] = 1
        body = {
            "clash-classical": f'payload: ["DOMAIN-SUFFIX,custom{i}.test"]',
            "dnsmasq": "server=/cn/1.1.1.1",
            "plain": "plain.test",
            "clash-domain": f'payload: ["+.source{i}.test"]',
            "clash-domain-text": f"+.source{i}.test",
            "autoproxy": f"||source{i}.test",
        }[s["format"]].encode()
        responses[s["url"]] = base64.b64encode(body) if s.get("encoding") == "base64" else body
    with httpx.Client(
        transport=httpx.MockTransport(
            lambda req: httpx.Response(200, content=responses[str(req.url)])
        )
    ) as client:
        output, report = build(config, client)
        assert [line for line in output.splitlines() if not line.startswith("[/")] == [
            "127.0.0.1:5335"
        ]
        assert set(report["sources"]) == {s["name"] for s in config["sources"]}
        for i, src in enumerate(config["sources"]):
            if src["format"] in ("autoproxy", "clash-domain", "clash-domain-text"):
                assert f"/source{i}.test/" in output
        config["sources"][0]["min_rules"] = 2
        with pytest.raises(ValueError, match="too few"):
            build(config, client)


def test_fallback_guard():
    with pytest.raises(ValueError, match="Fallback changed"):
        verify_fallback("P\n[/a.test/]D", "P\n[/a.test/]P")
    core = "D\nP\n[/a.test/]D\n[/*.a.test/]P"
    assert verify_fallback(core, core + "\n[/new.test/]D") == 1
    with pytest.raises(ValueError, match="Fallback changed"):
        verify_fallback(core, core + "\n[/x.a.test/]D")
    with pytest.raises(ValueError, match="Fallback changed"):
        verify_fallback(core, "D\nP\n[/a.test/]D")


def test_atomic(tmp_path):
    p = tmp_path / "out"
    write_atomic(p, "old")
    write_atomic(p, "new")
    assert p.read_bytes() == b"new"


def test_domain_text():
    rules = parse("# list\n+.a.test\nb.test\n.c.test", "clash-domain-text", Counter())
    assert list(rules) == [
        (2, Rule("a.test")),
        (3, Rule("b.test", "exact")),
        (4, Rule("c.test", "subdomain")),
    ]


def test_layers_and_inheritance():
    config = fixture()
    _, custom, extra = config["sources"]
    custom["merge"] = "override"
    extra.update(merge="fallback", priority=999)
    inputs = {
        "cn": "server=/cn/a.test/child.forced.test/1.1.1.1",
        "custom": 'payload: ["DOMAIN-SUFFIX,forced.test", "DOMAIN,exact.cn", "DOMAIN,one.test"]',
        "list": "||x.a.test\n||a.test\n||x.exact.cn\n||new.test\n@@||one.test\n@@||deep.child.forced.test",
    }
    output, _ = compile_rules(config, inputs)
    assert output.splitlines()[1:] == [
        "[/*.exact.cn/*.one.test/a.test/cn/]D",
        "[/exact.cn/forced.test/new.test/one.test/]P",
    ]
    config["sources"].reverse()
    assert compile_rules(config, inputs)[0] == output
    extra["merge"] = "typo"
    with pytest.raises(ValueError, match="unknown merge"):
        compile_rules(config, inputs)
