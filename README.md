# aic

A QEMU VM for running AI agents. The VM has no network card: all internet access goes through a
proxy on the host, which holds unknown requests until you allow or deny them.

## Setup

Needs `qemu`, `podman`, `virtiofsd`, `bubblewrap`, `socat`, `git`, `uv`, and access to `/dev/kvm` and `/dev/vhost-vsock`.

    uv tool install --editable .
    aic build          # about a minute or two
    aic start

## Logins

Keep the logins on the host, so agents in the VM can use them but not read them:

    claude setup-token     # on the host; prints a one-year token
    aic login claude       # paste it here

    aic login copilot      # explains which GitHub token to create

The VM only gets placeholders. The proxy swaps in the real token for `api.anthropic.com`, and for
Copilot's own endpoints but not the rest of the GitHub API.

## Use

    aic project add ~/dev/myproject      # clone the current branch into /work/myproject
    aic project add ~/dev/myproject myproject-x --branch x    # another local branch
    aic run -p myproject claude          # or: copilot
    aic shell myproject
    aic fetch myproject                  # agent's commits appear as aic/<branch>
    aic sync myproject                   # send your new commits as host/<branch>

    aic mount ~/some/folder [--rw]       # appears in /mnt/host
    aic podman push <image>              # copy a host image into the VM
    aic reset                            # fresh system disk, keeps /work

    aic pending
    aic allow 3 [--session|--domain|--always|--host]
    aic deny 3 [--always]
    aic rules list|add|rm
    aic log -f

Rules are in `~/.config/aic/rules.conf`, VM state in `~/.local/share/aic`; named VMs use `vms/<name>` in both.
`aic build` replaces the system disk; only `/work` is kept.

## What the agents know

`aic start` tells both agents about the VM: that they may use `sudo`, how approvals work, what is lost on a reset.
The text is in `src/aic/agent-context.md`. Add your own in `~/.config/aic/context.md`.

## Several VMs

    aic start --vm work                  # creates it the first time
    aic run --vm work -p myproject claude
    aic vm list
    aic vm rm work

`--vm` works with every command about a VM, or set `AIC_VM=work`. Each VM has its own `/work`, rules
(a copy of the default VM's, made when it is created) and log. The image and saved logins are shared.
`aic fetch --vm work` puts commits in `aic-work/<branch>`.

## Tools

Agents can ask the host to do things through an MCP server, `aic`, which is registered with both agents.
Every call follows the rules or asks you, like a web request.

- `podman_pull` pulls an image with the host's registry logins and loads it into the VM.
  To always allow some: `aic rules add "allow TOOL podman.pull/ghcr.io/myorg/*"`

## Limits

- Agents in the same VM are not isolated from each other, and can read logins stored in the VM.
- An allowed host can still receive data. Prefer rules with a narrow method and path.
- Review fetched code before running it on the host. In `--rw` mounts, also beware of symlinks.
- Containers in the VM share its network, and tools in them must support an HTTP proxy.
- Only HTTP(S) works. Git over SSH does not.

## Tests

    uv run pytest
