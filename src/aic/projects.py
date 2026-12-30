"""Projects: clones in /work that the host pushes to and fetches from over SSH."""
import json, os, re, shlex, subprocess, sys
from pathlib import Path
from aic import vm


def load():
    f = vm.STATE / "projects.json"
    return json.loads(f.read_text()) if f.exists() else {}


def save(table):
    (vm.STATE / "projects.json").write_text(json.dumps(table, indent=1))


def get(name):
    table = load()
    if name not in table:
        sys.exit(f"unknown project {name!r}, known: {', '.join(table) or 'none'}")
    return table[name]


def git(path, *args, **kw):
    env = {**os.environ, "GIT_SSH_COMMAND": shlex.join(vm.SSH[:-1])}
    return subprocess.run(["git", "-C", str(path), *args], check=True, env=env, text=True, **kw)


def remote(script):
    return subprocess.run([*vm.SSH, script], check=True, text=True, stdout=subprocess.PIPE,
                          stdin=subprocess.DEVNULL).stdout


def url(name):
    return f"agent@aic:/work/{name}"


def cmd_add(a):
    vm.need_vm()
    top = Path(git(a.path, "rev-parse", "--show-toplevel", stdout=subprocess.PIPE).stdout.strip())
    name, table = a.name or top.name, load()
    if not re.fullmatch(r"[A-Za-z0-9_][A-Za-z0-9._-]*", name):
        sys.exit("project name may only contain letters, digits, '.', '_' and '-'")
    if name in table:
        sys.exit(f"project {name} already exists")
    current = subprocess.run(["git", "-C", str(top), "symbolic-ref", "--short", "HEAD"],
                             capture_output=True, text=True).stdout.strip()
    branch = a.branch or current
    if not branch:
        sys.exit("no branch is checked out, choose one with --branch")
    if subprocess.run(["git", "-C", str(top), "show-ref", "--verify", "-q", f"refs/heads/{branch}"]).returncode:
        sys.exit(f"no local branch {branch!r} with commits in {top}")
    q = shlex.quote
    remote(f"set -e; test ! -e /work/{name} || {{ echo '/work/{name} already exists' >&2; exit 1; }}; "
           f"git init -q -b {q(branch)} /work/{name}; "
           f"git -C /work/{name} config receive.denyCurrentBranch updateInstead")
    # Only this branch is sent. --no-verify: do not run the repo's own push hooks.
    git(top, "push", "-q", "--no-verify", url(name), f"refs/heads/{branch}:refs/heads/{branch}")
    remote(f"git -C /work/{name} config receive.denyCurrentBranch refuse")
    table[name] = {"path": str(top), "branch": branch}
    save(table)
    print(f"{top} ({branch}) -> /work/{name}" + ("\nuncommitted changes are not included" if branch == current else ""))


def cmd_list(a):
    for name, p in load().items():
        print(f"{name}\t{p['path']}\t{p['branch']}")


def cmd_fetch(a):
    vm.need_vm()
    path = get(a.name)["path"]
    prefix = f"aic-{vm.NAME}" if vm.NAME else "aic"   # the same repo may be in several VMs
    # Removing outdated names would also remove those of other projects from the same repo.
    alone = sum(p["path"] == path for p in load().values()) == 1
    git(path, "-c", "fetch.fsckObjects=true", "fetch", "--no-tags", *(["--prune"] if alone else []), "--no-write-fetch-head",
        "--no-recurse-submodules", url(a.name), f"+refs/heads/*:refs/remotes/{prefix}/*")
    git(path, "--no-pager", "branch", "-r", "-v", "--list", f"{prefix}/*")
    print(f"review with: git diff HEAD...{prefix}/<branch>")


def cmd_sync(a):
    vm.need_vm()
    p = get(a.name)
    git(p["path"], "push", "-q", "--no-verify", url(a.name), f"+refs/heads/{p['branch']}:refs/remotes/host/{p['branch']}")
    print(f"in the VM: git merge host/{p['branch']}")


def unfetched(name, path):
    """Work in the VM that would be lost: uncommitted changes, stashes and commits missing on the host."""
    out = remote(f"cd /work/{name} && git status --porcelain && echo -- && "
                 f"git for-each-ref --format='%(objectname) %(refname)' refs/heads refs/stash")
    dirty, refs = out.split("--\n", 1)
    lost = ["uncommitted changes"] if dirty else []
    for line in refs.splitlines():
        sha, ref = line.split(" ", 1)
        if subprocess.run(["git", "-C", path, "cat-file", "-e", f"{sha}^{{commit}}"], capture_output=True).returncode:
            lost.append(ref)
    return lost


def cmd_rm(a):
    vm.need_vm()
    p = get(a.name)
    if not a.force and (lost := unfetched(a.name, p["path"])):
        sys.exit(f"not on the host yet: {', '.join(lost)}\nrun `aic fetch {a.name}{vm.FLAG}`, or use --force to discard")
    remote(f"rm -rf /work/{a.name}")
    table = load()
    del table[a.name]
    save(table)
