"""Logins kept on the host. The VM only sees placeholders; the proxy adds the real tokens."""
import getpass, json, os, re, subprocess, sys
from dataclasses import dataclass
from aic import rules, vm

FILE = "credentials.json"


@dataclass(frozen=True)
class Agent:
    env: str            # variable the agent reads its token from
    placeholder: str
    token: str          # what a real token looks like
    endpoints: tuple    # (host regex, path regex) that get the real token
    howto: str
    old_login: str      # shell test: is a login stored in the VM?
    remove_old: str


AGENTS = {
    "claude": Agent(
        "CLAUDE_CODE_OAUTH_TOKEN", "sk-ant-oat01-aic-placeholder-the-real-token-is-on-the-host",
        r"sk-ant-oat[\w-]+", ((r"api\.anthropic\.com", r"/.*"),),
        "On the host, run `claude setup-token` in another terminal and approve it in the browser.",
        "test -e /work/.agents/claude/.credentials.json",
        "aic run -- env -u CLAUDE_CODE_OAUTH_TOKEN claude auth logout"),
    "copilot": Agent(
        "COPILOT_GITHUB_TOKEN", "github_pat_aicPlaceholder0TheRealTokenIsOnTheHost",
        r"github_pat_\w+",
        # Not the rest of api.github.com: the token must not work for repositories.
        ((r"api\.github\.com", r"/copilot_internal/.*"),
         (r"api\.((individual|business|enterprise)\.)?githubcopilot\.com", r"/.*")),
        "Create a fine-grained token at https://github.com/settings/personal-access-tokens/new\n"
        "  Resource owner: your own account    Repository access: Public repositories\n"
        "  Permissions > Account: only `Copilot Requests`",
        "grep -rqE 'gh[ou]_|github_pat_' /work/.agents/copilot 2>/dev/null",
        "aic shell, then: env -u COPILOT_GITHUB_TOKEN copilot   and use /logout"),
}


def load(folder):
    try:
        return json.loads((folder / FILE).read_text())
    except FileNotFoundError:
        return {}


def save(folder, data):
    folder.mkdir(parents=True, exist_ok=True)
    tmp = folder / f".{FILE}.tmp"
    tmp.unlink(missing_ok=True)
    with open(os.open(tmp, os.O_WRONLY | os.O_CREAT | os.O_EXCL, 0o600), "w") as f:
        json.dump(data, f)
    tmp.replace(folder / FILE)


def inject(request, folder):
    """Replace whatever credential the VM sent. This also stops use of somebody else's account."""
    if request.scheme != "https" or request.port != 443:
        return
    if "authorization" not in request.headers and "x-api-key" not in request.headers:
        return
    path = request.path.split("?", 1)[0]
    if rules.ambiguous(path):
        return
    for name, agent in AGENTS.items():
        if any(re.fullmatch(h, request.host.lower()) and re.fullmatch(p, path) for h, p in agent.endpoints):
            if token := load(folder).get(name):
                request.headers.pop("x-api-key", None)
                request.headers["authorization"] = f"Bearer {token}"
            return


def sync_vm():
    """Give login sessions in the VM a placeholder for each saved login, and remove the others."""
    saved, script = load(vm.CONFIG), []
    for name, agent in AGENTS.items():
        script.append(f"sudo sed -i '/^{agent.env}=/d' /etc/environment")
        if saved.get(name):
            script.append(f"echo {agent.env}={agent.placeholder} | sudo tee -a /etc/environment >/dev/null")
    vm.run(*vm.SSH, "; ".join(script))


def running():
    """Logins are shared, so a change goes to every running VM."""
    return (name for name in vm.each() if vm.alive("qemu"))


def cmd_login(a):
    agent = AGENTS[a.agent]
    print(agent.howto)
    token = getpass.getpass("Paste the token (not shown): ").strip()
    if not re.fullmatch(agent.token, token, re.ASCII):
        sys.exit("that does not look like the right kind of token")
    save(vm.CONFIG, {**load(vm.CONFIG), a.agent: token})
    print(f"saved in {vm.CONFIG / FILE}")
    for name in running():
        sync_vm()
        print(f"VM {name}: restart any running {a.agent} sessions")
        if subprocess.run([*vm.SSH, agent.old_login], stdin=subprocess.DEVNULL).returncode == 0:
            fix = agent.remove_old.replace("aic run", f"aic run{vm.FLAG}").replace("aic shell", f"aic shell{vm.FLAG}")
            print(f"It still holds an earlier login that agents can read. Remove it with:\n  {fix}")


def cmd_logout(a):
    data = load(vm.CONFIG)
    if not data.pop(a.agent, None):
        sys.exit("no saved login")
    save(vm.CONFIG, data)
    for _ in running():
        sync_vm()
    print("removed from this machine; the token itself stays valid until you revoke it in your account settings")
