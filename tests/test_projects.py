import argparse, subprocess
import pytest
from aic import projects, vm


def git(path, *args):
    return subprocess.run(["git", "-C", str(path), "-c", "user.name=t", "-c", "user.email=t@t", *args],
                          check=True, capture_output=True, text=True).stdout.strip()


@pytest.fixture
def repo(tmp_path, monkeypatch):
    """A repo with branches main and feat; a local folder stands in for the VM's /work."""
    work, state, repo = tmp_path / "work", tmp_path / "state", tmp_path / "repo"
    for d in (work, state, repo):
        d.mkdir()
    monkeypatch.setattr(vm, "STATE", state)
    monkeypatch.setattr(vm, "need_vm", lambda: None)
    monkeypatch.setattr(projects, "url", lambda name: str(work / name))
    monkeypatch.setattr(projects, "remote", lambda script: subprocess.run(
        ["sh", "-c", script.replace("/work", str(work))], check=True, capture_output=True, text=True).stdout)
    git(repo, "init", "-q", "-b", "main")
    git(repo, "commit", "-q", "--allow-empty", "-m", "one")
    git(repo, "switch", "-qc", "feat")
    git(repo, "commit", "-q", "--allow-empty", "-m", "two")
    git(repo, "switch", "-q", "main")
    return repo


def add(repo, name, branch=None):
    projects.cmd_add(argparse.Namespace(path=str(repo), name=name, branch=branch))


def test_branch_is_sent_without_checking_it_out(repo, tmp_path):
    add(repo, "a")
    add(repo, "b", "feat")
    assert git(tmp_path / "work/a", "branch", "--format=%(refname:short)") == "main"
    assert git(tmp_path / "work/b", "branch", "--format=%(refname:short)") == "feat"
    assert git(tmp_path / "work/b", "log", "-1", "--format=%s") == "two"
    assert git(repo, "branch", "--show-current") == "main"


@pytest.mark.parametrize("branch", ["nope", "--all", "HEAD", "../x"])
def test_unknown_branch_adds_nothing(repo, tmp_path, branch):
    with pytest.raises(SystemExit, match="no local branch"):
        add(repo, "a", branch)
    assert projects.load() == {} and not (tmp_path / "work/a").exists()


def test_fetch_keeps_names_of_other_projects_from_the_same_repo(repo, tmp_path):
    add(repo, "a")
    add(repo, "b", "feat")
    for name in ("a", "b", "a"):
        projects.cmd_fetch(argparse.Namespace(name=name))
    assert git(repo, "branch", "-r", "--format=%(refname:short)").split() == ["aic/feat", "aic/main"]


def test_fetch_removes_outdated_names_of_a_single_project(repo, tmp_path):
    add(repo, "a")
    git(tmp_path / "work/a", "branch", "old")
    projects.cmd_fetch(argparse.Namespace(name="a"))
    git(tmp_path / "work/a", "branch", "-D", "old")
    projects.cmd_fetch(argparse.Namespace(name="a"))
    assert git(repo, "branch", "-r", "--format=%(refname:short)") == "aic/main"
