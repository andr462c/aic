"""Host tools for agents, served as MCP at http://aic.internal/mcp by the proxy itself.

Each call needs a rule such as `allow TOOL podman.pull/ghcr.io/myorg/*`, or your approval.
To add a tool: write a class like PodmanPull and list it in TOOLS.
"""
import asyncio, json, os, re, subprocess
from mitmproxy import http
from aic import vm

HOST = "aic.internal"
URL = f"http://{HOST}/mcp"
WAIT = 45   # Claude Code gives up on a request after 60 seconds
VERSIONS = ("2025-06-18", "2025-03-26")


class ToolError(Exception):
    """A failure the agent may read."""


class PodmanPull:
    name = "podman_pull"
    rule = "podman.pull"
    description = ("Pull a container image through the host, which has the registry logins, and load it into this "
                   "VM's podman. The user may have to approve it. Use this when `podman pull` is denied or needs a login.")
    schema = {"type": "object", "required": ["image"], "additionalProperties": False, "properties": {
        "image": {"type": "string", "description": "Full name with registry, e.g. ghcr.io/org/app:1.2"}}}
    # Registry host, path, optional tag and digest. Excludes transports such as dir: that read host files.
    image = re.compile(r"(?=[^/]*[.:])[a-z0-9][a-z0-9.-]*(:\d+)?(/[a-z0-9][a-z0-9._-]*)+(:[\w][\w.-]{0,127})?(@sha256:[0-9a-f]{64})?",
                       re.ASCII)

    def target(self, args):
        image = args.get("image")
        if set(args) != {"image"} or not isinstance(image, str) or not self.image.fullmatch(image):
            raise ToolError("give one full image name including the registry, e.g. docker.io/library/alpine:3.22")
        return image

    async def run(self, image):
        # A store of its own, so an agent cannot replace a tag that the user's own containers use.
        podman = ["podman", "--root", str(vm.STATE / "pull"), "--runroot",
                  f"{os.environ.get('XDG_RUNTIME_DIR', vm.STATE)}/aic-pull-{vm.CID}"]
        await command(*podman, "pull", "--quiet", "--", image)
        try:
            read, write = os.pipe()
            try:
                save = await asyncio.create_subprocess_exec(*podman, "save", "--", image, stdout=write,
                                                            stderr=subprocess.DEVNULL)
            finally:
                os.close(write)
            try:
                await command(*vm.SSH, "podman load", stdin=read)
            finally:
                os.close(read)
            if await save.wait():
                raise ToolError("could not export the image")
        finally:
            await command(*podman, "rmi", "--force", "--", image)
        return f"{image} is now available to podman in this VM"


TOOLS = {t.name: t for t in (PodmanPull(),)}


async def command(*cmd, stdin=subprocess.DEVNULL):
    p = await asyncio.create_subprocess_exec(*cmd, stdin=stdin, stdout=subprocess.DEVNULL, stderr=subprocess.PIPE)
    err = (await p.communicate())[1].decode(errors="replace").strip()
    if p.returncode:
        raise ToolError(err.splitlines()[-1][:500] if err else f"{cmd[0]} failed")


class Server:
    def __init__(self, gate):
        self.gate, self.jobs = gate, {}

    async def respond(self, flow):
        def reply(status, body=None):
            data = json.dumps(body) if body is not None else ""
            flow.response = http.Response.make(status, data, {"Content-Type": "application/json"})
        if flow.request.path.split("?")[0] != "/mcp":
            return reply(404)
        if flow.request.method != "POST":
            return reply(405)
        try:
            msg = json.loads(flow.request.content)
            method, params = msg["method"], msg.get("params") or {}
        except (ValueError, KeyError, TypeError, AttributeError):
            return reply(400, {"jsonrpc": "2.0", "id": None, "error": {"code": -32600, "message": "invalid request"}})
        if "id" not in msg:
            return reply(202)
        out = {"jsonrpc": "2.0", "id": msg["id"]}
        if method == "initialize":
            asked = params.get("protocolVersion")
            out["result"] = {"protocolVersion": asked if asked in VERSIONS else VERSIONS[0],
                             "capabilities": {"tools": {}}, "serverInfo": {"name": "aic", "version": "1"}}
        elif method == "ping":
            out["result"] = {}
        elif method == "tools/list":
            out["result"] = {"tools": [{"name": t.name, "description": t.description, "inputSchema": t.schema}
                                       for t in TOOLS.values()]}
        elif method == "tools/call" and params.get("name") in TOOLS:
            text, failed = await self.call(TOOLS[params["name"]], params.get("arguments") or {})
            out["result"] = {"content": [{"type": "text", "text": text}], "isError": failed}
        else:
            out["error"] = {"code": -32601, "message": "unknown method or tool"}
        reply(200, out)

    async def call(self, tool, args):
        """Start the job, or join it if it is already running, and wait a while for the result."""
        try:
            what = tool.target(args)
        except ToolError as e:
            return str(e), True
        key = (tool.name, what)
        if key not in self.jobs:
            self.jobs[key] = asyncio.create_task(self.job(tool, what))
        task = self.jobs[key]
        done, _ = await asyncio.wait({task}, timeout=WAIT)
        if not done:
            return "Not finished: waiting for the user's approval or still working. Call again with the same arguments.", False
        if self.jobs.get(key) is task:
            del self.jobs[key]
        return task.result()

    async def job(self, tool, what):
        target = ("TOOL", tool.rule, f"/{what}")
        full = f"TOOL {tool.rule}/{what}"
        try:
            verdict = self.gate.check(*target) or await self.gate.ask(target, full, None)
            self.gate.log(verdict, full)
            if verdict != "allow":
                return "The user denied this.", True
            return await tool.run(what), False
        except ToolError as e:
            self.gate.log("failed", full)
            return f"Failed: {e}", True
        except Exception:
            self.gate.logger.exception("tool failed")
            return "Failed: internal error in aic", True


def sync_vm():
    """Register the server with both agents, once per /work disk, so removing it there is respected."""
    script = (f"test -e /work/.agents/.aic-tools || {{ mkdir -p /work/.agents && cd /work && "
              f"{{ claude mcp get aic || claude mcp add --scope user --transport http aic {URL}; }} && "
              f"{{ copilot mcp get aic || copilot mcp add --transport http aic {URL}; }} && "
              f"touch /work/.agents/.aic-tools; }}")
    p = subprocess.run([*vm.SSH, script], stdin=subprocess.DEVNULL, capture_output=True, text=True)
    if p.returncode:
        print("note: could not register the aic tools with the agents:", (p.stderr or p.stdout).strip()[-300:])
