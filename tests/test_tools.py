import asyncio, json
import pytest
from mitmproxy.test import tflow, tutils
from aic import rules, tools
from aic.gate import Gate


class Fake(tools.PodmanPull):
    def __init__(self):
        self.ran = []

    async def run(self, image):
        self.ran.append(image)
        if "bad" in image:
            raise tools.ToolError("no such image")
        return "loaded"


@pytest.fixture
def setup(tmp_path, monkeypatch):
    fake = Fake()
    monkeypatch.setitem(tools.TOOLS, "podman_pull", fake)
    monkeypatch.setattr(tools, "WAIT", 0.1)
    (tmp_path / "rules.conf").write_text("allow * */*\nallow TOOL podman.pull/ghcr.io/org/*\ndeny TOOL podman.pull/no.test/*\n")
    return Gate(tmp_path, tmp_path / "rules.conf", hold=0.1, notify=False), fake


async def rpc(gate, method, params=None, **kw):
    body = json.dumps({"jsonrpc": "2.0", "id": 1, "method": method, "params": params or {}}).encode()
    f = tflow.tflow(req=tutils.treq(method=b"POST", host="aic.internal", port=80, scheme=b"http", path=b"/mcp", content=body))
    await gate.request(f)
    return json.loads(f.response.content)


async def pull(gate, image):
    r = (await rpc(gate, "tools/call", {"name": "podman_pull", "arguments": {"image": image}}))["result"]
    return r["content"][0]["text"], r["isError"]


def test_protocol(setup):
    async def go():
        r = await rpc(setup[0], "initialize", {"protocolVersion": "2025-03-26"})
        assert r["result"]["protocolVersion"] == "2025-03-26"
        assert [t["name"] for t in (await rpc(setup[0], "tools/list"))["result"]["tools"]] == ["podman_pull"]
        assert "error" in await rpc(setup[0], "tools/call", {"name": "nope"})
    asyncio.run(go())


def test_rules_decide(setup):
    gate, fake = setup

    async def go():
        assert await pull(gate, "ghcr.io/org/app:1") == ("loaded", False)
        assert await pull(gate, "ghcr.io/org/bad:1") == ("Failed: no such image", True)
        assert (await pull(gate, "no.test/x"))[1]
        assert fake.ran == ["ghcr.io/org/app:1", "ghcr.io/org/bad:1"]
    asyncio.run(go())


def test_unknown_image_waits_for_user_and_can_be_polled(setup):
    gate, fake = setup

    async def go():
        for _ in range(2):          # `allow * */*` must not cover tools
            assert "Call again" in (await pull(gate, "quay.io/x/y"))[0]
        assert len(gate.pending) == 1 and fake.ran == []
        assert "no domain" in gate.decide(1, "domain") and 1 in gate.pending
        gate.decide(1, "once")
        assert await pull(gate, "quay.io/x/y") == ("loaded", False)
        await pull(gate, "quay.io/x/y")
        assert len(gate.pending) == 1    # once means once
        gate.decide(2, "host")
        assert str(rules.load(gate.rules_file)[-1]) == "allow TOOL podman.pull/*"
        await asyncio.gather(*gate.tools.jobs.values())
    asyncio.run(go())


@pytest.mark.parametrize("image,ok", [
    ("docker.io/library/alpine", True), ("ghcr.io/a/b:1.2", True), ("reg.test:5000/a", True),
    ("ghcr.io/a@sha256:" + "0" * 64, True), ("alpine", False), ("library/alpine", False), ("dir:/etc", False),
    ("docker-archive:/etc/x", False), ("docker://ghcr.io/a", False), ("--help", False), ("-v.x/y", False),
    ("ghcr.io/../a", False), ("ghcr.io/a b", False), ("ghcr.io/a\n", False), ("localhost/a", False), (None, False),
])
def test_image_names(image, ok):
    try:
        assert tools.PodmanPull().target({"image": image}) == image and ok
    except tools.ToolError:
        assert not ok


def test_http_cannot_pose_as_tool(setup):
    f = tflow.tflow(req=tutils.treq(method=b"TOOL", host="podman.pull", path=b"/ghcr.io/org/x"))
    asyncio.run(setup[0].request(f))
    assert f.response.status_code == 403 and not setup[1].ran
