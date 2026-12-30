"""Tells the agents about the VM, through files both read in every session."""
from pathlib import Path
from aic import vm

OWN = "context.md"   # optional file in the config folder with the user's own additions


def text():
    own = vm.CONFIG / OWN
    return (Path(__file__).parent / "agent-context.md").read_text() + (f"\n{own.read_text()}" if own.exists() else "")


def sync_vm():
    vm.run(*vm.SSH, "sudo mkdir -p /etc/claude-code && sudo tee /etc/claude-code/CLAUDE.md >/dev/null",
           input=text().encode())
    vm.run(*vm.SSH, "umask 077 && mkdir -p /work/.agents/copilot/instructions && "   # Copilot rejects looser modes
                    "cat > /work/.agents/copilot/instructions/aic.instructions.md",
           input=f'---\napplyTo: "**"\n---\n{text()}'.encode())
