# Admin console

## Local read-only demo

With Go 1.27 or later, run these commands from the repository root.

```sh
demo_dir=$(mktemp -d)
(cd control && go build -o "$demo_dir/control" .)
(umask 077; "$demo_dir/control" admin-init "$demo_dir/admin.json" > "$demo_dir/login.json")
ADMIN_CREDENTIALS_FILE="$demo_dir/admin.json" \
ADMIN_STATE_FILE="$PWD/state/state.json" \
ADMIN_LISTEN=127.0.0.1:18082 \
  "$demo_dir/control" admin
```

Open <http://127.0.0.1:18082/> and use the generated login in `login.json`.
Stop the process with Ctrl-C.

## Linux write management

The write driver expects a systemd deployment with these components.

- A control process and a separate admin process that run as UID/GID 1000.
  The control process owns state at `/etc/control/state.json` and serves the
  internal SFTPGo hooks on a private listener. For a loopback-only host setup,
  set `CONTROL_LISTEN=127.0.0.1:18081` and configure the SFTPGo external-auth
  hook at `http://127.0.0.1:18081/auth`. Use a dedicated storage directory
  at `/srv/files` accessible to UID/GID 1000.
- A mode 0700 runtime directory owned by that user. Point
  `CONTROL_MANAGEMENT_SOCKET` and `ADMIN_MANAGEMENT_SOCKET` to the same path
  inside it. Point `ADMIN_STATE_FILE` to the control state.
- Separately installed Samba and SFTPGo workers under
  `unified-samba.service` and `unified-sftpgo.service`. Samba uses the generated
  include at `/etc/samba/managed.conf`. SFTPGo uses an in-memory provider backed
  by `/srv/control/sftpgo-folders.json` and sends all external-auth requests to
  the control process. The service helper reads listener settings from
  `/etc/unified-validation/sftpgo/sftpgo.json` when it restarts SFTPGo. The [demo settings](../compose.yml) show the SFTPGo
  provider, hooks, and WebClient configuration.
- A root-owned control binary at `/usr/local/bin/control`. The control user
  needs permission to execute only the exact `samba-apply` and `service-control`
  subcommands through sudo. Keep the admin process isolated from the shared
  data and give it read-only filesystem access.
- HTTPS for remote admin access. Set `ADMIN_TLS_CERT_FILE` and
  `ADMIN_TLS_KEY_FILE` for direct TLS. Behind a TLS reverse proxy, restrict the
  backend listener to the proxy and set `ADMIN_TRUSTED_PROXY` to its peer IP.

The Compose demo uses fixture mode, which disables write management. For a Linux
deployment, use mode 0600 state at `/etc/control/state.json`. The control
process creates its mode 0600 key at `/etc/control/credential.key` when it
first protects file credentials. Keep that key with protected backups of the
state. Leave
`CONTROL_FIXTURE_MODE` unset. Applying changes restarts active workers to revoke
open sessions, so saves can briefly disconnect all file clients.
