"""Network rules, one per line: `allow|deny METHOD[,METHOD]|* host[:port]/path-glob`.

For host tools: `allow TOOL podman.pull/ghcr.io/myorg/*`.
"""
import re
from dataclasses import dataclass
from fnmatch import fnmatchcase
from pathlib import Path
from urllib.parse import unquote

DEFAULTS = Path(__file__).parent / "default-rules.conf"


@dataclass(frozen=True)
class Rule:
    action: str
    methods: tuple
    host: str
    path: str

    def __str__(self):
        return f"{self.action} {','.join(self.methods)} {self.host}{self.path}"

    def matches(self, method, host, path):
        # Host and path are matched separately, so a host glob can never match text in a path.
        # `*` means any HTTP method. Tools run on the host, so they must be named.
        return ((method in self.methods or "*" in self.methods and method != "TOOL")
                and fnmatchcase(host.lower(), self.host) and fnmatchcase(path, self.path))


def parse(line):
    m = re.fullmatch(r"(allow|deny)\s+(\*|[A-Za-z]+(?:,[A-Za-z]+)*)\s+([^/\s]+)(/\S*)", line.strip())
    if not m:
        raise ValueError(f"bad rule {line.strip()!r}, expected e.g. 'allow GET pypi.org/*'")
    return Rule(m[1], tuple(m[2].upper().split(",")), m[3].lower(), m[4])


def load(file):
    if not file.exists():
        return []
    return [parse(l) for l in file.read_text().splitlines() if l.strip() and not l.lstrip().startswith("#")]


def ensure(file):
    if not file.exists():
        file.parent.mkdir(parents=True, exist_ok=True)
        file.write_text(DEFAULTS.read_text())


def add(file, rule):
    ensure(file)
    if rule not in load(file):
        text = file.read_text()
        file.write_text(text + ("" if text.endswith("\n") or not text else "\n") + f"{rule}\n")


def remove(file, number):
    rule = load(file)[number]
    lines = file.read_text().splitlines()
    keep = [l for l in lines if not l.strip() or l.lstrip().startswith("#") or parse(l) != rule]
    file.write_text("\n".join(keep) + "\n")
    return rule


def escape(text):
    return re.sub(r"([*?\[])", r"[\1]", text)


def ambiguous(path):
    """Paths a server could read differently than we do, e.g. /allowed/../secret."""
    decoded = unquote(unquote(path)).replace("\\", "/")
    return any(part.split(";")[0] in ("..", ".") for part in decoded.split("/"))


def check(rules, method, host, path):
    """'deny', 'allow' or None (ask the user). Deny wins; `path` excludes the query."""
    hits = {r.action for r in rules if r.matches(method, host, path)}
    if "deny" in hits:
        return "deny"
    return "allow" if "allow" in hits and not ambiguous(path) else None
