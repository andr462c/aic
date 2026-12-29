import argparse
import pytest
from aic import cli, credentials, rules, vm


@pytest.fixture
def home(tmp_path, monkeypatch):
    monkeypatch.setattr(vm, "SHARED", tmp_path / "s")
    monkeypatch.setattr(vm, "CONFIG", tmp_path / "c")
    vm.SHARED.mkdir()
    vm.select("")
    yield tmp_path
    monkeypatch.undo()
    vm.select("")


def make(name):
    vm.select(name)
    vm.create()


def test_vms_are_separate(home):
    rules.add(vm.RULES, rules.parse("allow GET mine.test/*"))
    seen = {(vm.CID, vm.PROXY_PORT, vm.VSOCK_PORT, vm.STATE, vm.RULES)}
    for name in ("work", "play"):
        make(name)
        assert rules.parse("allow GET mine.test/*") in rules.load(vm.RULES)
        seen.add((vm.CID, vm.PROXY_PORT, vm.VSOCK_PORT, vm.STATE, vm.RULES))
        assert f"VSOCK-CONNECT:{vm.CID}:22" in " ".join(vm.SSH)
    assert all(len(set(column)) == 3 for column in zip(*seen))
    rules.add(vm.RULES, rules.parse("allow GET play.test/*"))
    assert rules.parse("allow GET play.test/*") not in rules.load(vm.CONFIG / "rules.conf")


def test_removed_id_is_reused_only_when_free(home):
    make("a")
    first = vm.CID
    make("b")
    vm.select("")
    vm.cmd_rm(argparse.Namespace(name="a", yes=True))
    make("c")
    assert vm.CID == first and vm.names() == ["", "b", "c"]
    assert not (vm.CONFIG / "vms/a").exists()


def test_each_restores_selection(home):
    make("a")
    assert [n for n in vm.each()] == ["default", "a"] and vm.NAME == "a"


@pytest.mark.parametrize("name", ["../x", "A", "a/b", "-a", "a" * 32, "."])
def test_bad_names(home, name):
    with pytest.raises(SystemExit):
        vm.select(name)


def test_unknown_vm_is_not_created_by_accident(home, monkeypatch):
    monkeypatch.setattr("sys.argv", ["aic", "status", "--vm", "typo"])
    with pytest.raises(SystemExit, match="no VM named typo"):
        cli.main()
    assert not (vm.SHARED / "vms").exists()


def test_default_vm_cannot_be_removed(home):
    with pytest.raises(SystemExit, match="default VM"):
        vm.cmd_rm(argparse.Namespace(name="default", yes=True))


def test_run_keeps_options_for_the_command():
    a = cli.parser().parse_args(["run", "--vm", "work", "-p", "x", "tool", "--vm", "other"])
    assert (a.vm, a.project, a.command) == ("work", "x", ["tool", "--vm", "other"])
