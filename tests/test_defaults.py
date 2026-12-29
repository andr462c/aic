import pytest
from aic import rules


@pytest.mark.parametrize("method,host,path,want", [
    ("POST", "platform.claude.com", "/v1/oauth/token", "allow"),
    ("GET", "platform.claude.com", "/v1/oauth/hello", "allow"),
    ("GET", "api.anthropic.com", "/api/oauth/profile", "allow"),
    ("POST", "api.anthropic.com", "/v1/messages", "allow"),
    ("POST", "api.anthropic.com", "/v1/files", None),      # could upload data to someone else's account
    ("POST", "mcp-proxy.anthropic.com", "/v1/mcp/x", None),
    ("POST", "github.com", "/someone/repo.git/git-receive-pack", None),
])
def test_defaults(method, host, path, want):
    assert rules.check(rules.load(rules.DEFAULTS), method, host, path) == want
