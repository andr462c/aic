import pytest
from aic import rules

R = [rules.parse(l) for l in ("allow GET,HEAD pypi.org/*", "allow * *.example.com/*", "deny * bad.example.com/*",
                              "allow POST api.test/v1/messages*", "allow GET alt.test:8443/x")]


@pytest.mark.parametrize("method,host,path,want", [
    ("GET", "pypi.org", "/simple/x", "allow"),
    ("GET", "PyPI.org", "/", "allow"),
    ("POST", "pypi.org", "/simple/x", None),
    ("GET", "evil.com", "/pypi.org/", None),
    ("GET", "a.example.com", "/", "allow"),
    ("GET", "example.com", "/", None),
    ("GET", "evil.com", "/x.example.com/", None),       # host glob must not reach into the path
    ("GET", "a.example.com.evil.com", "/", None),
    ("GET", "bad.example.com", "/", "deny"),
    ("POST", "api.test", "/v1/messages", "allow"),
    ("POST", "api.test", "/v1/files", None),
    ("POST", "api.test", "/v1/messages/../files", None),
    ("POST", "api.test", "/v1/messages/%2e%2e/files", None),
    ("POST", "api.test", "/v1/messages/%252e%252e%252ffiles", None),
    ("GET", "alt.test:8443", "/x", "allow"),
    ("GET", "alt.test", "/x", None),
])
def test_check(method, host, path, want):
    assert rules.check(R, method, host, path) == want


@pytest.mark.parametrize("line", ["GET pypi.org/*", "allow GET pypi.org", "allow pypi.org/", "permit GET a/b"])
def test_bad_rules(line):
    with pytest.raises(ValueError):
        rules.parse(line)


def test_file_roundtrip(tmp_path):
    f = tmp_path / "c/rules.conf"
    rule = rules.parse("allow GET new.test/*")
    rules.add(f, rule)
    rules.add(f, rule)
    loaded = rules.load(f)          # also proves the default rules are valid
    assert loaded.count(rule) == 1 and len(loaded) > 5
    assert rules.remove(f, loaded.index(rule)) == rule
    assert rule not in rules.load(f) and "# Claude Code" in f.read_text()


def test_escape():
    r = rules.Rule("allow", ("GET",), "a.test", rules.escape("/a*[b]?"))
    assert r.matches("GET", "a.test", "/a*[b]?") and not r.matches("GET", "a.test", "/axb")
