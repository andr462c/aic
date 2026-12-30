"""Sandboxed VM for AI agents. All internet access needs your approval."""
import argparse, json, os, shlex, socket, subprocess, sys
from aic import credentials, projects, rules, vm


def control(op, **kw):
    s = socket.socket(socket.AF_UNIX)
    try:
        s.connect(str(vm.STATE / "control.sock"))
    except OSError:
        sys.exit(f"the proxy is not running, use: aic start{vm.FLAG}")
    s.sendall(json.dumps({"op": op, **kw}).encode() + b"\n")
    print(s.makefile().read())


def size(n):
    for unit in ("B", "KB", "MB"):
        if n < 1024:
            return f"{n:.0f} {unit}"
        n /= 1024
    return f"{n:.1f} GB"


def cmd_status(a):
    a_name = vm.NAME
    running, proxy = vm.alive("qemu"), vm.alive("proxy")
    print("VM:     ", vm.NAME or "default", "running" if running else "stopped")
    if running and not proxy:
        print("proxy:   NOT RUNNING, so the VM has no internet; see proxy.log, then: aic stop, aic start")
    else:
        print("proxy:  ", "running" if proxy else "stopped")
    print("logins: ", ", ".join(k for k in credentials.AGENTS if credentials.load(vm.CONFIG).get(k)) or "none saved on the host")
    if running:
        for name, m in vm.mounts().items():
            state = "" if vm.alive(f"fs{m['slot']}") else "  NOT WORKING, unmount it and mount it again"
            print(f"mount:   {m['path']} -> /mnt/host/{name} ({'rw' if m['rw'] else 'ro'}){state}")
    if proxy:
        print("\nheld requests:")
        control("pending")
    others = [f"{name} ({'running' if vm.alive('qemu') else 'stopped'})" for name in vm.each() if name != (a_name or "default")]
    if others:
        print("\nother VMs:", ", ".join(others))
    logs = sorted(vm.STATE.glob("*.log"))
    if logs:
        print(f"\nlogs in {vm.STATE}:")
        for f in logs:
            print(f"  {size(f.stat().st_size):>8}  {f.name}")


def cmd_shell(a):
    vm.ssh_exec(f"cd {folder(a.project)} && exec bash -l" if a.project else "")


def cmd_run(a):
    command = a.command[1:] if a.command[:1] == ["--"] else a.command
    if not command:
        sys.exit("usage: aic run [-p PROJECT] COMMAND ...")
    vm.ssh_exec(f"cd {folder(a.project) if a.project else '/work'} && exec {shlex.join(command)}")


def folder(project):
    projects.get(project)
    return f"/work/{project}"


def cmd_rules_list(a):
    rules.ensure(vm.RULES)
    print(f"# {vm.RULES}")
    for i, r in enumerate(rules.load(vm.RULES), 1):
        print(f"{i}\t{r}")


def cmd_rules_add(a):
    text = " ".join(a.rule)
    rule = rules.parse(text if text.startswith(("allow ", "deny ")) else f"allow {text}")
    rules.add(vm.RULES, rule)
    print(f"added: {rule}")


def cmd_rules_rm(a):
    if not 1 <= a.number <= len(rules.load(vm.RULES)):
        sys.exit("no such rule, see: aic rules list")
    print(f"removed: {rules.remove(vm.RULES, a.number - 1)}")


def cmd_log(a):
    log = vm.STATE / "requests.log"
    if not log.exists():
        sys.exit("no requests yet")
    os.execvp("tail", ["tail", "-n", "50", *(["-F"] if a.follow else []), str(log)])


def parser():
    p = argparse.ArgumentParser(prog="aic", description=__doc__)
    top = p.add_subparsers(required=True, metavar="command")

    def add(parent, name, fn, help, *args, one_vm=True):
        s = parent.add_parser(name, help=help, description=help)
        for flags, kw in args:
            s.add_argument(*flags, **kw)
        if one_vm:
            s.add_argument("--vm", metavar="NAME", default=argparse.SUPPRESS, help="which VM (default: the default VM)")
        s.set_defaults(fn=fn)
        return s

    def arg(*flags, **kw):
        return flags, kw

    add(top, "build", vm.cmd_build, "build the image all VMs share; resets everything outside /work",
        arg("--from", dest="base", metavar="IMAGE", help="Ubuntu image to build on"),
        arg("--update", action="store_true", help="ignore the build cache, to get new versions"), one_vm=False)
    add(top, "start", vm.cmd_start, "start the VM and proxy; --vm with a new name creates a VM", arg("--memory", default="2G"), arg("--cpus", default="2"))
    add(top, "stop", vm.cmd_stop, "stop the VM and proxy")
    add(top, "reset", vm.cmd_reset, "start over with a fresh system disk; keeps /work",
        arg("-y", "--yes", action="store_true", help="do not ask"), arg("--memory", default="2G"), arg("--cpus", default="2"))
    add(top, "status", cmd_status, "show VM, proxy, logins, mounts, held requests and logs")
    add(top, "shell", cmd_shell, "open a shell in the VM", arg("project", nargs="?"))
    add(top, "run", cmd_run, "run a command in the VM, e.g. aic run -p myproject claude",
        arg("-p", "--project"), arg("command", nargs=argparse.REMAINDER))

    add(top, "mount", vm.cmd_mount, "share a host folder with the VM",
        arg("path"), arg("name", nargs="?"), arg("--rw", action="store_true", help="allow writing (default: read-only)"))
    add(top, "unmount", vm.cmd_unmount, "remove a shared folder", arg("name"))

    v = top.add_parser("vm", help="manage named VMs").add_subparsers(required=True, metavar="action")
    add(v, "list", vm.cmd_list, "list VMs", one_vm=False)
    add(v, "rm", vm.cmd_rm, "delete a named VM and everything in it", arg("name"),
        arg("-y", "--yes", action="store_true", help="do not ask"), one_vm=False)

    pod = top.add_parser("podman", help="use host images in the VM").add_subparsers(required=True, metavar="action")
    add(pod, "push", vm.cmd_podman_push, "copy an image from the host into the VM", arg("image"))
    add(top, "login", credentials.cmd_login, "keep an agent's login on the host, out of the VM", arg("agent", choices=list(credentials.AGENTS)), one_vm=False)
    add(top, "logout", credentials.cmd_logout, "forget the saved login", arg("agent", choices=list(credentials.AGENTS)), one_vm=False)

    proj = top.add_parser("project", help="manage clones in the VM").add_subparsers(required=True, metavar="action")
    add(proj, "add", projects.cmd_add, "clone a host repo into the VM", arg("path"), arg("name", nargs="?"),
        arg("-b", "--branch", help="local branch to send (default: the one checked out)"))
    add(proj, "list", projects.cmd_list, "list projects")
    add(proj, "rm", projects.cmd_rm, "delete the clone in the VM", arg("name"), arg("--force", action="store_true"))
    add(top, "fetch", projects.cmd_fetch, "bring the agent's commits to the host as aic/<branch>", arg("name"))
    add(top, "sync", projects.cmd_sync, "send new host commits to the VM as host/<branch>", arg("name"))

    add(top, "pending", lambda a: control("pending"), "list held requests")
    s = add(top, "allow", lambda a: control(a.scope, id=a.id), "allow a held request (default: once)", arg("id", type=int))
    scope = s.add_mutually_exclusive_group()
    for name, text in (("once", "only this request"), ("session", "this path until aic stops"),
                       ("domain", "this method on all paths of this domain until aic stops"),
                       ("always", "save a rule for this path"), ("host", "save a rule for this method on the whole host")):
        scope.add_argument(f"--{name}", dest="scope", action="store_const", const=name, help=text)
    s.set_defaults(scope="once")
    add(top, "deny", lambda a: control("deny-always" if a.always else "deny", id=a.id), "deny a held request",
        arg("id", type=int), arg("--always", action="store_true", help="save a rule for this path"))
    r = top.add_parser("rules", help="manage network rules").add_subparsers(required=True, metavar="action")
    add(r, "list", cmd_rules_list, "list rules")
    add(r, "add", cmd_rules_add, "add a rule, e.g. 'allow GET pypi.org/*'", arg("rule", nargs="+"))
    add(r, "rm", cmd_rules_rm, "remove a rule by number", arg("number", type=int))
    add(top, "log", cmd_log, "show recent requests", arg("-f", "--follow", action="store_true"))
    return p


def main():
    a = parser().parse_args()
    vm.SHARED.mkdir(parents=True, exist_ok=True, mode=0o700)
    if "vm" in a:
        vm.select(a.vm)
    if vm.NAME not in vm.names() and a.fn not in (vm.cmd_start, vm.cmd_list, vm.cmd_rm):
        sys.exit(f"no VM named {vm.NAME}, create it with: aic start{vm.FLAG}")
    try:
        a.fn(a)
    except subprocess.CalledProcessError as e:
        sys.exit(f"aic: {os.path.basename(str(e.cmd[0]))} failed (exit {e.returncode})")
    except (EOFError, KeyboardInterrupt):
        sys.exit("cancelled")
    except ValueError as e:
        sys.exit(f"aic: {e}")
