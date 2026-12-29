# Plan
I would like a sandbox for an ai agent.
The isolation should be handle by a qemu ligth vm. 

## Requirements
- The container should be a simple qemu ligth vm.
- I should be able connect get a terminal inside the vm where i can run the ai agent
- I would like to be able to mount folders from the host to the vm. And the other way.
- The vm should not have direct internet access
- All internet access must go through a proxy on the host
- The proxy should have a whitelist. If a request that does not match the whitelist is requested i would idealy like the following:
    - The Agent halt waiting for the request to return. The proxy notifies/popop/something with a message for the request.
    - I have the options to accept once, add to whitelist, deny
- Idealy this proxy setup could be a general api for the vm such that it is easy to extend with other tools (eg mcp servers, ...). This would then be an internet tool.
I would like a simple cli interface for handling the container. eg start, stop, mount, shell

## Open questions
I would like to have an option to make the vm run podman images from the host. These images are protected behind credentials that i would not like the agent to have. This could be solved with a credential proxy (maybe a tool). or maybe i can pull on the host and share the images with the vm such that the credential proxy is not needed.

# Design decisions

## Threat model
Mainly agent mistakes, but prompt injection should also be made significantly harder.

## VM
- QEMU `q35`, no network card, unneeded devices disabled. (`microvm` was considered; it has no hotplug.)
- One default VM shared by several agents, plus named VMs for sensitive projects.
- Agents sharing a VM are not isolated from each other. Same project: worktrees. Different projects: separate clones.
- Terminal: SSH over vsock.

## Disks and templates
- Read-only base image + overlay per VM. `reset` deletes the overlay.
- `/work` is a separate disk and survives a reset.
- Templates are built on the host with podman, then converted to a disk image.
- `aic-base` = Ubuntu 24.04 + `aic-setup`. An existing Ubuntu/Debian image can be used with `--from`,
  which runs the same `aic-setup` on top of it. See `templates/`.
- Templates live outside the agent's reach, since they are built with host network access. No secrets in them.

## Git
- Clones live in `/work`. The host fetches from the VM over SSH; the VM has no access to the host repo or remote.
- Never run git on the host inside a folder the agent controls.

## Mounts
- virtiofs, hotplugged live, read-only by default.
- In writable mounts, `.git`, `.vscode`, `.envrc` and similar are forced read-only by the host.
- Limit: a protected path that does not exist yet can still be created by the agent.

## Network
- Host daemon based on mitmproxy, reached through vsock. HTTPS is decrypted with a CA installed in the VM.
- Rules match host + method + path. Exempt list for tools that reject the CA.
- Unmatched requests are held: allow once / for the session / always, or deny. After a timeout the VM gets
  a 403 asking it to retry; the prompt stays open and duplicates share it.
- The proxy resolves DNS and blocks loopback/LAN addresses.
- Raw TCP inside `CONNECT` is disabled (`rawtcp=false`). mitmproxy forwards it without approval by default.
- Only the VM can use the proxy: the vsock listener checks the VM id, and the local port only accepts the proxy's own relay.
- The proxy must fail closed: it is not loaded as a reloadable mitmproxy script, and internal errors block the request.
- Rules live on the host only. Approvals cannot be given from inside the VM.
- Later: LLM API key injection, and MCP servers/tools behind the same policy and approval layer.

## Tools
- MCP server at `http://aic.internal/mcp`, answered by the proxy. Rules use the method `TOOL`, which `*` does not include.
- First tool: `podman_pull`. It uses its own image store, so agents cannot change the host's images.

## Podman images
Pull on the host and copy into the VM (`podman save | podman load`). No registry credentials in the VM.

## Language
Python.

## Agents
- Claude Code and GitHub Copilot CLI are installed in the image. `aic build --update` upgrades them.
- Claude login: a `claude setup-token` token stays on the host and the proxy injects it (`aic login claude`).
- Copilot login: the same, with a fine-grained GitHub token that only has `Copilot Requests` (`aic login copilot`).

# Milestones
1. (Done) Prototype with `aic-base`.
2. (Done) CLI v1 as a Python package: projects, fetch/sync, mounts, approvals, rules, log, both agents.
3. (Done) `podman push`, `reset`, Claude and Copilot logins kept on the host.
4. Real project image with `--from` (including its `ENV`), worktrees, named VMs (done; a new one
   starts with a copy of the default VM's rules).
5. (Started) Tool API / MCP.
