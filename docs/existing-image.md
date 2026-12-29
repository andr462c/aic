# Building a VM from an existing Ubuntu image

No new Containerfile is needed. Log in to the registry on the host, then:

    podman login registry.example.com
    aic build --from registry.example.com/team/dev:latest

This runs `aic-setup` and `aic-agents` (in `src/aic/image/`) on top of the image. Not tested with a real project image yet.

- The image must be Ubuntu based (Debian needs a different kernel package name in `aic-setup`).
- `ENTRYPOINT`/`CMD` are ignored, since the VM boots systemd.
- `ENV` is not carried over yet. Add needed values to `/etc/environment`.
- Anything secret in the image is readable by the agent.
