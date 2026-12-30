"""Build, run and connect to the VM."""
import itertools, json, os, re, shutil, signal, socket, subprocess, sys, tempfile, time
from pathlib import Path
from aic import rules

HERE = Path(__file__).resolve().parent
SHARED = Path(os.environ.get("AIC_STATE", Path.home() / ".local/share/aic"))   # image, keys and the default VM
CONFIG = Path(os.environ.get("AIC_CONFIG", Path.home() / ".config/aic"))
FIRST_CID = int(os.environ.get("AIC_CID", "4242"))
SLOTS = 8
PROTECTED = [".git", ".vscode", ".idea", ".envrc", ".claude", ".mcp.json"]
MITM = [str(Path(sys.executable).parent / "mitmdump"), "--set", f"confdir={SHARED / 'ca'}"]


def select(name):
    """Choose which VM the rest of the program works on. '' is the default VM."""
    global NAME, FLAG, STATE, RULES, CID, VSOCK_PORT, PROXY_PORT, SSH
    name = "" if name == "default" else name
    if name and not re.fullmatch(r"[a-z0-9][a-z0-9-]{0,30}", name):
        sys.exit("VM names may only contain lowercase letters, digits and '-', at most 31 characters")
    NAME, FLAG = name, f" --vm {name}" if name else ""
    STATE = SHARED / "vms" / name if name else SHARED
    RULES = CONFIG / "vms" / name / "rules.conf" if name else CONFIG / "rules.conf"
    CID = FIRST_CID   # identifies the VM on the host; each one needs its own
    if name and (STATE / "cid").exists():
        CID = int((STATE / "cid").read_text())
    VSOCK_PORT, PROXY_PORT = 3128 + CID - 4242, 13128 + CID - 4242
    SSH = ["ssh", "-i", str(SHARED / "ssh"), "-o", f"ProxyCommand=socat - VSOCK-CONNECT:{CID}:22",
           "-o", "IdentitiesOnly=yes", "-o", f"UserKnownHostsFile={STATE / 'known_hosts'}",
           "-o", "StrictHostKeyChecking=accept-new", "-o", "LogLevel=ERROR", "agent@aic"]


def names():
    return ["", *sorted(f.parent.name for f in SHARED.glob("vms/*/cid"))]


def each():
    """Select every VM in turn, then go back to the current one."""
    current = NAME
    try:
        for name in names():
            select(name)
            yield name or "default"
    finally:
        select(current)


def create():
    used = {FIRST_CID, *(int(f.read_text()) for f in SHARED.glob("vms/*/cid"))}
    STATE.mkdir(parents=True, mode=0o700, exist_ok=True)
    rules.ensure(CONFIG / "rules.conf")
    RULES.parent.mkdir(parents=True, exist_ok=True)
    shutil.copy(CONFIG / "rules.conf", RULES)
    (STATE / "cid").write_text(str(next(c for c in itertools.count(FIRST_CID) if c not in used)))
    print(f"creating VM {NAME}, with a copy of the default VM's rules")
    select(NAME)


select(os.environ.get("AIC_VM", ""))


def run(*cmd, **kw):
    return subprocess.run([str(c) for c in cmd], check=True, **kw)


def spawn(name, cmd, env=None):
    log = open(STATE / f"{name}.log", "wb")
    p = subprocess.Popen([str(c) for c in cmd], stdin=subprocess.DEVNULL, stdout=log, stderr=log,
                         start_new_session=True, env={**os.environ, **(env or {})})
    (STATE / f"{name}.pid").write_text(f"{p.pid} {started(p.pid)}")
    return p


def started(pid):
    """Start time of a process, or None. Tells a reused pid from our own process."""
    try:
        fields = Path(f"/proc/{pid}/stat").read_text().rsplit(")", 1)[1].split()
    except (OSError, IndexError):
        return None
    return None if fields[0] == "Z" else fields[19]


def pid_of(name):
    try:
        pid, start = (STATE / f"{name}.pid").read_text().split()
    except (OSError, ValueError):
        return None
    return int(pid) if started(pid) == start else None


def kill(name):
    if pid := pid_of(name):
        os.killpg(pid, signal.SIGTERM)
    (STATE / f"{name}.pid").unlink(missing_ok=True)


def alive(name):
    return pid_of(name) is not None


def need_vm():
    if not alive("qemu"):
        sys.exit(f"the VM is not running, use: aic start{FLAG}")


def qmp(*commands):
    s = socket.socket(socket.AF_UNIX)
    s.connect(str(STATE / "qmp.sock"))
    f = s.makefile("rw")
    f.readline()
    for execute, arguments in [("qmp_capabilities", {}), *commands]:
        f.write(json.dumps({"execute": execute, "arguments": arguments}) + "\n")
        f.flush()
        while "event" in (reply := json.loads(f.readline())):
            pass
        if "error" in reply:
            sys.exit(f"qemu: {reply['error']['desc']}")


def mounts():
    f = STATE / "mounts.json"
    return json.loads(f.read_text()) if f.exists() else {}


def cmd_build(a):
    if running := [name for name in each() if alive("qemu")]:
        sys.exit(f"all VMs share the image, so stop them first. Running: {', '.join(running)}")
    if not (SHARED / "ssh").exists():
        run("ssh-keygen", "-q", "-t", "ed25519", "-N", "", "-f", SHARED / "ssh")
    ca = SHARED / "ca/mitmproxy-ca-cert.pem"
    if not ca.exists():
        p = subprocess.Popen([*MITM, "-n"], stdout=subprocess.DEVNULL, start_new_session=True)
        for _ in range(100):
            if ca.exists():
                break
            time.sleep(0.2)
        os.killpg(p.pid, signal.SIGTERM)
        p.wait()
    with tempfile.TemporaryDirectory(dir=SHARED) as tmp:
        tmp = Path(tmp)
        for f in ("Containerfile", "aic-setup", "aic-agents"):
            shutil.copy(HERE / "image" / f, tmp)
        shutil.copy(ca, tmp / "ca.pem")
        shutil.copy(SHARED / "ssh.pub", tmp / "ssh.pub")
        base = ["--build-arg", f"BASE={a.base}"] if a.base else []
        run("podman", "build", "-t", "localhost/aic-vm", *base, *(["--no-cache", "--pull=always"] if a.update else []), tmp)
        ctr = run("podman", "create", "localhost/aic-vm", "true", capture_output=True, text=True).stdout.strip()
        try:
            for f in ("vmlinuz", "initrd"):
                run("podman", "cp", f"{ctr}:/boot/aic-{f}", SHARED / f)
            raw = tmp / "root.raw"
            export = subprocess.Popen(["podman", "export", ctr], stdout=subprocess.PIPE)
            run("mke2fs", "-q", "-t", "ext4", "-L", "aic-root", "-d", "-", raw, "20G", stdin=export.stdout)
            if export.wait():
                sys.exit("podman export failed")
        finally:
            run("podman", "rm", ctr, stdout=subprocess.DEVNULL)
        run("qemu-img", "convert", "-O", "qcow2", raw, SHARED / "base.qcow2")
    for _ in each():
        (STATE / "root.qcow2").unlink(missing_ok=True)   # an overlay is only valid for its own base
        (STATE / "known_hosts").unlink(missing_ok=True)


def cmd_start(a):
    if alive("qemu"):
        sys.exit("already running")
    if not (SHARED / "base.qcow2").exists():
        sys.exit("no image yet, use: aic build")
    if NAME not in names():
        create()
    rules.ensure(RULES)
    rules.load(RULES)   # fail now if the file has a mistake
    root, work = STATE / "root.qcow2", STATE / "work.qcow2"
    if not root.exists():
        run("qemu-img", "create", "-q", "-f", "qcow2", "-b", SHARED / "base.qcow2", "-F", "qcow2", root)
    if not work.exists():
        raw = STATE / "work.raw"
        run("mke2fs", "-q", "-t", "ext4", "-L", "aic-work", "-E", "root_owner=1000:1000", raw, "50G")
        run("qemu-img", "convert", "-O", "qcow2", raw, work)
        raw.unlink()
    (STATE / "mounts.json").unlink(missing_ok=True)
    spawn("proxy", [sys.executable, "-m", "aic.gate"],
          {"AIC_PROXY_STATE": str(STATE), "AIC_PROXY_RULES": str(RULES), "AIC_PROXY_PORT": str(PROXY_PORT),
           "AIC_VM_CID": str(CID), "AIC_VSOCK_PORT": str(VSOCK_PORT), "AIC_VM": NAME,
           "AIC_PROXY_CONFIG": str(CONFIG), "AIC_PROXY_CA": str(SHARED / "ca")})
    ports = [x for i in range(SLOTS) for x in ("-device", f"pcie-root-port,id=slot{i},chassis={i + 1},slot={i + 1}")]
    spawn("qemu", [
        "qemu-system-x86_64", "-nodefaults", "-no-user-config", "-display", "none", "-nic", "none",
        "-machine", "q35,accel=kvm,memory-backend=mem,usb=off", "-cpu", "host", "-smp", a.cpus, "-m", a.memory,
        "-object", f"memory-backend-memfd,id=mem,size={a.memory},share=on",
        "-kernel", SHARED / "vmlinuz", "-initrd", SHARED / "initrd",
        "-append", "root=LABEL=aic-root rw console=ttyS0 quiet "
                   f"systemd.hostname={'aic-' + NAME if NAME else 'aic'} systemd.setenv=AIC_PORT={VSOCK_PORT}",
        "-serial", f"file:{STATE / 'console.log'}",
        "-drive", f"file={root},if=virtio,format=qcow2", "-drive", f"file={work},if=virtio,format=qcow2",
        "-device", f"vhost-vsock-pci,guest-cid={CID}", "-device", "virtio-rng-pci",
        "-qmp", f"unix:{STATE / 'qmp.sock'},server=on,wait=off", *ports])
    t = time.time()
    while time.time() - t < 90:
        if not alive("qemu"):
            break
        if subprocess.run([*SSH, "mountpoint -q /work"], capture_output=True, stdin=subprocess.DEVNULL).returncode == 0:
            from aic import context, credentials, tools
            credentials.sync_vm()
            context.sync_vm()
            tools.sync_vm()
            print(f"ready in {time.time() - t:.1f}s")
            return
        time.sleep(0.3)
    sys.exit(f"VM did not come up, see {STATE}/qemu.log and console.log")


def cmd_stop(a):
    if alive("qemu"):
        subprocess.run([*SSH, "sudo systemctl poweroff"], capture_output=True)
        for _ in range(100):
            if not alive("qemu"):
                break
            time.sleep(0.2)
    for name in ["qemu", "vsock", "proxy", *(f"fs{m['slot']}" for m in mounts().values())]:
        kill(name)


def cmd_reset(a):
    root = STATE / "root.qcow2"
    if not a.yes:
        print("This deletes everything in the VM outside /work, such as packages you installed.")
        if alive("qemu"):
            print("The VM is running and will be restarted, which ends all sessions in it.")
        if input("Reset the VM? [y/N] ").strip().lower() != "y":
            sys.exit("cancelled")
    was_running = alive("qemu")
    if was_running:
        cmd_stop(a)
    root.unlink(missing_ok=True)
    if was_running:
        cmd_start(a)


def cmd_list(a):
    for name in each():
        print(f"{name}\t{'running' if alive('qemu') else 'stopped'}\t{STATE}")


def cmd_rm(a):
    select(a.name)
    if not NAME:
        sys.exit("the default VM cannot be removed; to clear its system disk use: aic reset")
    if NAME not in names():
        sys.exit(f"no VM named {NAME}, see: aic vm list")
    if alive("qemu"):
        sys.exit(f"stop it first: aic stop{FLAG}")
    if not a.yes:
        print(f"This deletes VM {NAME} with all its projects, images, agent history, rules and logs.\n"
              "Commits you have not fetched are lost.")
        if input(f"Type the name to confirm: ").strip() != NAME:
            sys.exit("cancelled")
    if (STATE / "pull").exists():   # holds files owned by podman's sub-users
        run("podman", "unshare", "rm", "-rf", "--", STATE / "pull")
    shutil.rmtree(STATE)
    shutil.rmtree(RULES.parent, ignore_errors=True)


def cmd_podman_push(a):
    need_vm()
    if subprocess.run(["podman", "image", "exists", a.image]).returncode:
        sys.exit(f"no such image on the host, try: podman pull {a.image}")
    save = subprocess.Popen(["podman", "save", a.image], stdout=subprocess.PIPE)
    load = subprocess.run([*SSH, "podman load"], stdin=save.stdout)
    save.stdout.close()
    if save.wait() or load.returncode:
        sys.exit("copying the image failed")


def ssh_exec(command=""):
    """Replace this process with an SSH session."""
    need_vm()
    tty = ["-t"] if sys.stdin.isatty() else []
    os.execvp("ssh", [*SSH[:-1], *tty, SSH[-1], *([command] if command else [])])


def cmd_mount(a):
    need_vm()
    src, table = Path(a.path).resolve(strict=True), mounts()
    if not src.is_dir() or src in (Path("/"), Path.home()):
        sys.exit("refusing: not a folder, or your whole home/root folder")
    name = a.name or src.name
    if not name.replace("-", "").replace("_", "").replace(".", "").isalnum() or name.startswith("."):
        sys.exit("mount name may only contain letters, digits, '-', '_' and '.'")
    if name in table:
        sys.exit(f"{name} is already mounted")
    slot = next((i for i in range(SLOTS) if i not in [m["slot"] for m in table.values()]), None)
    if slot is None:
        sys.exit("no free mount slots")
    # bwrap is the sandbox: virtiofsd sees only this folder, with protected paths read-only on top.
    sockdir = STATE / f"fs{slot}"
    sockdir.mkdir(exist_ok=True)
    (sockdir / "s").unlink(missing_ok=True)
    guard = [x for p in PROTECTED if (src / p).exists() for x in ("--ro-bind", src / p, f"/share/{p}")]
    spawn(f"fs{slot}", [
        "bwrap", "--unshare-all", "--new-session", "--ro-bind", "/usr", "/usr",
        "--symlink", "usr/lib", "/lib", "--symlink", "usr/lib", "/lib64", "--proc", "/proc", "--dev", "/dev",
        "--bind", sockdir, "/sock", "--bind" if a.rw else "--ro-bind", src, "/share", *(guard if a.rw else []),
        "/usr/lib/virtiofsd", "--socket-path=/sock/s", "--shared-dir=/share", "--sandbox=none",
        *([] if a.rw else ["--readonly"])])
    for _ in range(50):
        if (sockdir / "s").exists():
            break
        time.sleep(0.1)
    else:
        sys.exit(f"virtiofsd failed, see {STATE}/fs{slot}.log")
    qmp(("chardev-add", {"id": f"c{slot}", "backend": {"type": "socket", "data": {
            "addr": {"type": "unix", "data": {"path": str(sockdir / "s")}}, "server": False}}}),
        ("device_add", {"driver": "vhost-user-fs-pci", "id": f"fs{slot}", "chardev": f"c{slot}",
                        "tag": f"aic{slot}", "bus": f"slot{slot}"}))
    table[name] = {"slot": slot, "path": str(src), "rw": a.rw}
    (STATE / "mounts.json").write_text(json.dumps(table))
    target = f"/mnt/host/{name}"
    run(*SSH, f"sudo mkdir -p {target}; for i in $(seq 50); do sudo mount -t virtiofs aic{slot} {target} "
              f"2>/dev/null && exit 0; sleep 0.1; done; exit 1")
    print(f"{src} -> {target} ({'read-write' if a.rw else 'read-only'})")


def cmd_unmount(a):
    need_vm()
    table = mounts()
    if a.name not in table:
        sys.exit("not mounted")
    slot = table[a.name]["slot"]
    run(*SSH, f"sudo umount /mnt/host/{a.name}")
    qmp(("device_del", {"id": f"fs{slot}"}))
    for _ in range(50):   # the guest has to release the device first
        time.sleep(0.2)
        if not alive(f"fs{slot}"):
            break
    kill(f"fs{slot}")
    qmp(("chardev-remove", {"id": f"c{slot}"}))
    del table[a.name]
    (STATE / "mounts.json").write_text(json.dumps(table))
