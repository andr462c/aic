"""mitmproxy addon: apply the rules and hold everything else until the user decides."""
import asyncio, functools, ipaddress, json, logging, os, signal, socket, time
from pathlib import Path
from mitmproxy import http
from aic import credentials, rules, tools

SCOPES = {"once", "session", "domain", "always", "host", "deny", "deny-always"}


class Gate:
    def __init__(self, state, rules_file, hold=120, notify=True, config=None, vm_name=""):
        self.config = Path(config or Path(rules_file).parent)   # where the logins are
        self.vm_name = vm_name
        self.state, self.rules_file, self.hold, self.popup = Path(state), Path(rules_file), hold, notify
        self.pending = {}   # id -> held request
        self.once = {}      # full request -> approvals given after it had timed out
        self.session = set()
        self.session_rules = []
        self.next_id = 1
        self.tasks = set()
        self.popups = set()
        self.tools, self.logger = tools.Server(self), logging.getLogger("aic")
        self.relay_ports = set()   # local ports of our own relay, the only clients we accept
        self.open = False          # tests only: accept any local client

    async def running(self):
        sock = self.state / "control.sock"
        sock.unlink(missing_ok=True)
        self.server = await asyncio.start_unix_server(self.control, sock)
        sock.chmod(0o600)

    def client_connected(self, client):
        if not self.open and client.peername[1] not in self.relay_ports:
            client.error = "aic: not a connection from the VM"

    async def relay(self, cid, proxy_port, reader, writer):
        """Pass one vsock connection on to mitmproxy, which can only listen on TCP."""
        out = None
        s = socket.socket()
        s.setblocking(False)
        s.bind(("127.0.0.1", 0))   # reserve and register the port before connecting
        port = s.getsockname()[1]
        try:
            if writer.get_extra_info("peername")[0] != cid:
                return
            self.relay_ports.add(port)
            await asyncio.get_running_loop().sock_connect(s, ("127.0.0.1", proxy_port))
            back, out = await asyncio.open_connection(sock=s)
            await asyncio.gather(pump(reader, out), pump(back, writer))
        except OSError:
            pass
        finally:
            self.relay_ports.discard(port)
            s.close() if out is None else out.close()
            writer.close()

    def log(self, decision, full):
        fd = os.open(self.state / "requests.log", os.O_WRONLY | os.O_CREAT | os.O_APPEND, 0o600)
        with open(fd, "w") as f:
            f.write(f"{time.strftime('%F %T')}\t{decision}\t{ascii(full)[1:-1]}\n")

    def check(self, method, host, path):
        try:
            # Deny rules in the file also win over what was allowed for the session.
            verdict = rules.check(rules.load(self.rules_file) + self.session_rules, method, host, path)
        except ValueError as e:   # a broken rules file must not open anything
            logging.error(f"{self.rules_file}: {e}")
            return None
        if verdict is None and (method, host, path) in self.session:
            return "allow"
        return verdict

    async def request(self, flow: http.HTTPFlow):
        try:
            await self.handle(flow)
        except Exception:   # mitmproxy would log this and let the request through
            logging.exception("request blocked after an internal error")
            flow.response = http.Response.make(403, "aic: internal error, request blocked\n")

    async def handle(self, flow):
        r = flow.request
        if r.host.lower() == tools.HOST:   # answered here, never sent anywhere
            return await self.tools.respond(flow)
        if r.method.upper() == "TOOL":     # reserved for rules about tools
            flow.response = http.Response.make(403, "aic: bad method\n")
            return
        # r.host is where we connect; the Host header is chosen by the client, so replace it.
        default = {"http": 80, "https": 443}.get(r.scheme)
        name = f"[{r.host}]" if ":" in r.host else r.host.lower()
        host = name if r.port == default else f"{name}:{r.port}"
        r.host_header = host
        target = (r.method.upper(), host, r.path.split("?", 1)[0])
        full = f"{target[0]} {'http://' if r.scheme == 'http' else ''}{host}{r.path}"
        verdict = self.check(*target)
        if verdict is None and self.once.get(full):
            self.once[full] -= 1
            verdict = "allow"
        if verdict is None:
            verdict = await self.ask(target, full, self.hold)
        self.log(verdict, full)
        if verdict != "allow":
            text = {"deny": "aic: request denied",
                    "timeout": "aic: still awaiting user approval, retry later"}[verdict]
            flow.response = http.Response.make(403, text + "\n", {"Content-Type": "text/plain"})
            return
        credentials.inject(r, self.config)

    async def ask(self, target, full, hold):
        entry = next((e for e in self.pending.values() if e["full"] == full), None)
        if not entry:
            entry = {"id": self.next_id, "target": target, "full": full, "waiting": 0,
                     "future": asyncio.get_running_loop().create_future()}
            self.pending[self.next_id] = entry
            self.next_id += 1
            if self.popup:
                task = asyncio.create_task(self.notify(entry))
                self.tasks.add(task)
                task.add_done_callback(self.tasks.discard)
        entry["waiting"] += 1
        try:
            return await asyncio.wait_for(asyncio.shield(entry["future"]), hold)
        except asyncio.TimeoutError:
            return "timeout"
        finally:
            entry["waiting"] -= 1

    def responseheaders(self, flow):
        flow.response.stream = True   # otherwise live agent output is held back until complete

    async def notify(self, entry):
        method, host, _ = entry["target"]
        whole = f"Always allow {host}" if method == "TOOL" else f"Always {method} on {host}"
        exact = "Always this one" if method == "TOOL" else "Always this path"
        domain = [] if method == "TOOL" else [f"--action=domain=Session: {method} on {host}"[:80]]
        body = ascii(entry["full"])[1:-1][:500].replace("&", "&amp;").replace("<", "&lt;")
        try:
            p = await asyncio.create_subprocess_exec(
                "notify-send", "--app-name=aic", "--expire-time=0", "--action=once=Allow once", "--action=session=Allow session",
                *domain, f"--action=always={exact}", f"--action=host={whole}"[:80],
                "--action=deny=Deny", f"Agent request #{entry['id']}" + (f" in VM {self.vm_name}" if self.vm_name else ""), body,
                stdout=asyncio.subprocess.PIPE, start_new_session=True)   # `done` closes it, not `aic stop`
            self.popups.add(p)
            waiter = asyncio.ensure_future(p.communicate())
            await asyncio.wait({waiter, entry["future"]}, return_when=asyncio.FIRST_COMPLETED)
            if not waiter.done():
                p.send_signal(signal.SIGINT)   # only SIGINT makes notify-send close the popup
            choice = (await waiter)[0].decode().strip()
            self.popups.discard(p)
            if choice:
                self.decide(entry["id"], choice)
        except OSError as e:
            logging.warning(f"no desktop notification: {e}")

    def done(self):
        for p in self.popups:
            if p.returncode is None:
                p.send_signal(signal.SIGINT)

    def decide(self, id, scope):
        if scope not in SCOPES or id not in self.pending:
            return "no such request"
        if scope == "domain" and self.pending[id]["target"][0] == "TOOL":
            return "tools have no domain, use --session or --host"
        entry = self.pending.pop(id)
        method, host, path = entry["target"]
        note = entry["full"]
        if scope == "session":
            self.session.add(entry["target"])
        elif scope == "domain":
            self.session_rules.append(rules.Rule("allow", (method,), rules.escape(host), "/*"))
            note = f"{method} on {host} until aic stops"
        elif scope == "once" and not entry["waiting"]:
            self.once[entry["full"]] = self.once.get(entry["full"], 0) + 1
        elif scope in ("always", "host", "deny-always"):
            action = "deny" if scope == "deny-always" else "allow"
            glob = "/*" if scope == "host" else rules.escape(path)
            rule = rules.Rule(action, (method,), rules.escape(host), glob)
            rules.add(self.rules_file, rule)
            note = f"rule added: {rule}"
        entry["future"].set_result("deny" if scope.startswith("deny") else "allow")
        # Release other held requests that the new decision covers.
        for other in list(self.pending.values()):
            if verdict := self.check(*other["target"]):
                self.pending.pop(other["id"])["future"].set_result(verdict)
        return f"{scope}: {note}"

    async def control(self, reader, writer):
        try:
            cmd = json.loads(await reader.readline())
            if cmd["op"] == "pending":
                out = "\n".join(f"{i}\t{ascii(e['full'])[1:-1]}" for i, e in self.pending.items()) or "nothing pending"
            else:
                out = self.decide(cmd["id"], cmd["op"])
            writer.write(out.encode())
            await writer.drain()
        finally:
            writer.close()

    async def server_connect(self, data):
        # Do not change data.server.address here: mitmproxy would stop reusing connections and hang
        # after five requests. `guard_dns` repeats this check for the lookup that is actually used.
        host, port = data.server.address[:2]
        try:
            infos = await asyncio.get_running_loop().getaddrinfo(host, port, type=socket.SOCK_STREAM)
            require_public(host, infos)
        except OSError as e:
            data.server.error = f"aic: cannot connect to {host}: {e}"


async def pump(reader, writer):
    while data := await reader.read(65536):
        writer.write(data)
        await writer.drain()
    if writer.can_write_eof():
        writer.write_eof()


def is_public(ip):
    return ipaddress.ip_address(ip).is_global


def require_public(host, infos):
    if not all(is_public(info[4][0]) for info in infos):
        raise OSError(f"{host} resolves to a private address")


def guard_dns(loop):
    """Check every lookup when it is used, so a name cannot switch to the host or LAN after the first check."""
    lookup = loop.getaddrinfo

    async def guarded(host, *args, **kw):
        infos = await lookup(host, *args, **kw)
        require_public(host, infos)
        return infos
    loop.getaddrinfo = guarded


async def serve(env):
    # Not loaded as a `-s` script: mitmproxy reloads those on change, and runs without them if that fails.
    from mitmproxy.options import Options
    from mitmproxy.tools.dump import DumpMaster
    state = Path(env["AIC_PROXY_STATE"])
    guard_dns(asyncio.get_running_loop())
    master = DumpMaster(Options(listen_host="127.0.0.1", listen_port=int(env["AIC_PROXY_PORT"]),
                                confdir=env.get("AIC_PROXY_CA") or str(state / "ca")))
    # rawtcp must stay off: otherwise non-HTTP traffic inside CONNECT skips the approval step.
    master.options.update(connection_strategy="lazy", rawtcp=False)
    gate = Gate(state, env["AIC_PROXY_RULES"], float(env.get("AIC_HOLD", "120")), env.get("AIC_NOTIFY", "1") == "1",
                env.get("AIC_PROXY_CONFIG"), env.get("AIC_VM", ""))
    master.addons.add(gate)
    if env.get("AIC_TEST_OPEN") == "1":
        gate.open = True
    else:
        vsock = socket.socket(socket.AF_VSOCK, socket.SOCK_STREAM)
        vsock.bind((socket.VMADDR_CID_ANY, int(env["AIC_VSOCK_PORT"])))
        handler = functools.partial(gate.relay, int(env["AIC_VM_CID"]), int(env["AIC_PROXY_PORT"]))
        gate.vsock_server = await asyncio.start_server(handler, sock=vsock)
    asyncio.get_running_loop().add_signal_handler(signal.SIGTERM, master.shutdown)
    await master.run()


if __name__ == "__main__":
    asyncio.run(serve(os.environ))
