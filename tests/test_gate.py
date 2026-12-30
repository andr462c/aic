import asyncio, http.client, http.server, socket, threading
import pytest
from mitmproxy.test import tflow, tutils
from aic import rules
from aic import credentials, gate as gate_module
from aic.gate import Gate


def flow(method="GET", host="a.test", path="/x", port=443, scheme="https", header=None):
    return tflow.tflow(req=tutils.treq(method=method.encode(), host=host, port=port, scheme=scheme.encode(),
                                       path=path.encode(), authority=b"", headers=((b"host", (header or host).encode()),)))


@pytest.fixture
def gate(tmp_path):
    (tmp_path / "rules.conf").write_text("allow GET ok.test/*\ndeny * no.test/*\n")
    return Gate(tmp_path, tmp_path / "rules.conf", hold=0.2, notify=False)


async def send(gate, *flows):
    tasks = [asyncio.create_task(gate.request(f)) for f in flows]
    await asyncio.sleep(0.02)
    return tasks


def status(f):
    return f.response.status_code if f.response else "passed"


def test_rules_apply_without_asking(gate):
    async def go():
        ok, no = flow(host="ok.test"), flow(host="no.test")
        await asyncio.gather(*await send(gate, ok, no))
        assert (status(ok), status(no), gate.pending) == ("passed", 403, {})
    asyncio.run(go())


@pytest.mark.parametrize("scope,want", [("once", "passed"), ("session", "passed"), ("deny", 403)])
def test_decision_releases_request(gate, scope, want):
    async def go():
        f = flow()
        t = await send(gate, f)
        assert not t[0].done()
        gate.decide(1, scope)
        await t[0]
        assert status(f) == want
        again = flow()
        t = await send(gate, again)
        assert bool(gate.pending) == (scope != "session")
        await t[0]
    asyncio.run(go())


def test_timeout_then_late_approval_is_used_once(gate):
    async def go():
        fs = [flow(path="/x?k=1") for _ in range(4)]
        await asyncio.gather(*await send(gate, fs[0], fs[1]))
        assert [status(f) for f in fs[:2]] == [403, 403] and len(gate.pending) == 1
        gate.decide(1, "once")
        await gate.request(fs[2])
        await gate.request(fs[3])
        assert [status(f) for f in fs[2:]] == ["passed", 403]
    asyncio.run(go())


def test_host_scope_keeps_method_and_releases_others(gate):
    async def go():
        a, b, post = flow(path="/1"), flow(path="/2"), flow(method="POST", path="/1")
        t = await send(gate, a, b, post)
        gate.decide(1, "host")
        await asyncio.gather(*t)
        assert [status(f) for f in (a, b, post)] == ["passed", "passed", 403]
        assert str(rules.load(gate.rules_file)[-1]) == "allow GET a.test/*"
    asyncio.run(go())


def test_host_header_and_port_cannot_mislead(gate):
    async def go():
        spoof, port = flow(host="evil.test", header="ok.test"), flow(host="ok.test", port=22)
        plain = flow(host="ok.test", port=443, scheme="http")
        t = await send(gate, spoof, port, plain)
        assert [e["full"] for e in gate.pending.values()] == \
            ["GET evil.test/x", "GET ok.test:22/x", "GET http://ok.test:443/x"]
        assert spoof.request.host_header == "evil.test"
        await asyncio.gather(*t)
    asyncio.run(go())


def test_broken_rules_file_opens_nothing(gate):
    gate.rules_file.write_text("allow GET ok.test/*\nnonsense\n")
    assert gate.check("GET", "ok.test", "/") is None


@pytest.mark.parametrize("host,blocked", [("127.0.0.1", True), ("192.168.1.1", True), ("::1", True),
                                          ("169.254.169.254", True), ("1.1.1.1", False)])
def test_private_addresses(gate, host, blocked):
    class D:
        class server:
            address, error = (host, 443), None
    asyncio.run(gate.server_connect(D))
    assert bool(D.server.error) == blocked


def test_internal_error_blocks(gate):
    gate.log = lambda *a: 1 / 0
    f = flow(host="ok.test")
    asyncio.run(gate.request(f))
    assert status(f) == 403


@pytest.mark.parametrize("host,port,scheme,sent,want", [
    ("api.anthropic.com", 443, "https", {"authorization": "Bearer x"}, "Bearer real"),
    ("api.anthropic.com", 443, "https", {"x-api-key": "attacker"}, "Bearer real"),
    ("api.anthropic.com", 443, "https", {}, None),
    ("api.anthropic.com", 80, "http", {"authorization": "Bearer x"}, "Bearer x"),
    ("api.anthropic.com", 8443, "https", {"authorization": "Bearer x"}, "Bearer x"),
    ("api.anthropic.com.evil.test", 443, "https", {"authorization": "Bearer x"}, "Bearer x"),
    ("evil.test", 443, "https", {"authorization": "Bearer x"}, "Bearer x"),
])
def test_token_only_goes_to_anthropic(gate, host, port, scheme, sent, want):
    gate.rules_file.write_text("allow * *anthropic.com*/*\nallow * *evil.test/*\n")
    credentials.save(gate.rules_file.parent, {"claude": "real"})
    f = flow(host=host, port=port, scheme=scheme, header="api.anthropic.com")
    f.request.headers.update(sent)
    asyncio.run(gate.request(f))
    assert status(f) == "passed"
    assert f.request.headers.get("authorization") == want and "x-api-key" not in f.request.headers


def test_denied_request_gets_no_token(gate):
    gate.rules_file.write_text("deny * api.anthropic.com/*\n")
    credentials.save(gate.rules_file.parent, {"claude": "real"})
    f = flow(host="api.anthropic.com")
    f.request.headers["authorization"] = "Bearer x"
    asyncio.run(gate.request(f))
    assert status(f) == 403 and f.request.headers["authorization"] == "Bearer x"


def test_credentials_file_is_private(tmp_path):
    credentials.save(tmp_path, {"claude": "real"})
    assert (tmp_path / credentials.FILE).stat().st_mode & 0o777 == 0o600


def test_name_cannot_switch_to_private_address():
    async def go():
        loop = asyncio.get_running_loop()
        answers = iter(["1.1.1.1", "127.0.0.1"])

        async def lookup(host, port, **kw):
            return [(socket.AF_INET, socket.SOCK_STREAM, 6, "", (next(answers), port))]
        loop.getaddrinfo = lookup
        gate_module.guard_dns(loop)
        await loop.getaddrinfo("rebind.test", 80)
        with pytest.raises(OSError, match="private address"):
            await asyncio.open_connection("rebind.test", 80)
    asyncio.run(go())


def test_many_requests_on_one_connection(tmp_path, monkeypatch):
    """Runs the real proxy: a hostname upstream must be reused, not hang after five requests."""
    monkeypatch.setattr(gate_module, "is_public", lambda ip: True)

    class Upstream(http.server.BaseHTTPRequestHandler):
        protocol_version = "HTTP/1.1"

        def do_GET(self):
            self.send_response(200)
            self.send_header("Content-Length", "2")
            self.end_headers()
            self.wfile.write(b"ok")

        def log_message(self, *a):
            pass
    upstream = http.server.ThreadingHTTPServer(("127.0.0.1", 0), Upstream)
    threading.Thread(target=upstream.serve_forever, daemon=True).start()
    with socket.socket() as s:
        s.bind(("127.0.0.1", 0))
        port = s.getsockname()[1]
    (tmp_path / "rules.conf").write_text("allow GET localhost:*/*\n")

    def client():
        c = http.client.HTTPConnection("127.0.0.1", port, timeout=5)
        return [(c.request("GET", f"http://localhost:{upstream.server_port}/{i}"), c.getresponse().read())[1]
                for i in range(12)]

    async def go():
        proxy = asyncio.create_task(gate_module.serve({
            "AIC_PROXY_STATE": str(tmp_path), "AIC_PROXY_RULES": str(tmp_path / "rules.conf"),
            "AIC_PROXY_PORT": str(port), "AIC_NOTIFY": "0", "AIC_HOLD": "1", "AIC_TEST_OPEN": "1"}))
        for _ in range(100):
            await asyncio.sleep(0.05)
            try:
                socket.create_connection(("127.0.0.1", port), 1).close()
                break
            except OSError:
                pass
        try:
            return await asyncio.to_thread(client)
        finally:
            proxy.cancel()
    try:
        assert asyncio.run(go()) == [b"ok"] * 12
    finally:
        upstream.shutdown()


@pytest.mark.parametrize("host,path,injected", [
    ("api.github.com", "/copilot_internal/user", True),
    ("api.githubcopilot.com", "/chat/completions", True),
    ("api.individual.githubcopilot.com", "/meta", True),
    ("api.github.com", "/user/repos", False),
    ("api.github.com", "/copilot_internal/../user/repos", False),
    ("api.github.com", "/copilot_internal/%2e%2e/user/repos", False),
    ("github.com", "/copilot_internal/user", False),
    ("telemetry.individual.githubcopilot.com", "/x", False),
    ("api.anthropic.com", "/v1/messages", False),       # one agent's token never goes to the other
])
def test_copilot_token_only_goes_to_copilot(gate, host, path, injected):
    credentials.save(gate.rules_file.parent, {"copilot": "real"})
    f = flow(host=host, path=path)
    f.request.headers["authorization"] = "Bearer x"
    credentials.inject(f.request, gate.rules_file.parent)
    assert f.request.headers["authorization"] == ("Bearer real" if injected else "Bearer x")


def test_placeholders_look_like_tokens():
    import re
    assert all(re.fullmatch(a.token, a.placeholder) for a in credentials.AGENTS.values())


@pytest.mark.parametrize("how", ["decide", "done"])
def test_popup_stays_until_answered_then_closes(gate, tmp_path, monkeypatch, how):
    fake = tmp_path / "notify-send"
    fake.write_text(f"#!/bin/sh\ntrap 'echo closed > {tmp_path}/closed; exit' INT\n"
                    f"echo \"$@\" > {tmp_path}/args\nwhile :; do sleep 0.02; done\n")
    fake.chmod(0o755)
    monkeypatch.setenv("PATH", f"{tmp_path}:/usr/bin:/bin")
    gate.popup = True

    async def go():
        f = flow()
        await gate.request(f)               # times out, the popup must stay
        await asyncio.sleep(0.1)
        assert "--expire-time=0" in (tmp_path / "args").read_text() and not (tmp_path / "closed").exists()
        gate.decide(1, "deny") if how == "decide" else gate.done()
        await asyncio.wait_for(asyncio.gather(*gate.tasks), 2)
        assert (tmp_path / "closed").exists() and not gate.popups
    asyncio.run(go())


def test_only_our_relay_may_use_the_proxy_port(gate):
    class Client:
        peername, error = ("127.0.0.1", 5000), None
    gate.client_connected(Client)
    assert Client.error
    Client.error = None
    gate.relay_ports.add(5000)
    gate.client_connected(Client)
    assert Client.error is None


@pytest.mark.parametrize("cid,want", [("127.0.0.1", b"hello"), ("other-vm", b"")])
def test_relay_checks_the_sender(gate, cid, want):
    """TCP stands in for vsock: the first peername field is the VM id there, the address here."""
    async def go():
        async def echo(r, w):
            assert w.get_extra_info("peername")[1] in gate.relay_ports
            w.write(await r.read())
            w.close()
        proxy = await asyncio.start_server(echo, "127.0.0.1", 0)
        port = proxy.sockets[0].getsockname()[1]
        front = await asyncio.start_server(lambda r, w: gate.relay(cid, port, r, w), "127.0.0.1", 0)
        r, w = await asyncio.open_connection(*front.sockets[0].getsockname())
        w.write(b"hello")
        w.write_eof()
        try:
            got = await asyncio.wait_for(r.read(), 2)
        except ConnectionResetError:   # refused with our data unread
            got = b""
        assert got == want
        w.close()
        await asyncio.sleep(0.05)
        assert not gate.relay_ports
    asyncio.run(go())


def test_domain_scope(gate):
    async def go():
        first, path, post, sub, parent = (flow(host="a.site.com", path="/1"), flow(host="a.site.com", path="/2?q=1"),
                                          flow(method="POST", host="a.site.com"), flow(host="b.a.site.com"),
                                          flow(host="site.com"))
        t = await send(gate, first, path, post, sub, parent)
        before = gate.rules_file.read_text()
        assert "GET on a.site.com" in gate.decide(1, "domain")
        await asyncio.gather(*t)
        assert [status(f) for f in (first, path, post, sub, parent)] == ["passed", "passed", 403, 403, 403]
        assert gate.rules_file.read_text() == before      # only for this session
        assert gate.check("GET", "a.site.com", "/x/../y") is None
        gate.rules_file.write_text("deny * a.site.com/private/*\n")
        assert gate.check("GET", "a.site.com", "/private/x") == "deny"
    asyncio.run(go())
