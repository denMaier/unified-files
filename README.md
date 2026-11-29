# Unified Files

Unified Files manages file accounts, shared folders, and read/write grants in one
control plane. Samba serves SMB. SFTPGo serves SFTP, WebDAV, and the browser file
client. The Go service supplies the account configuration and embeds an admin
console.

## Try it locally

Run the disposable file-service demo with Docker and Compose.

```sh
docker compose up -d --build --wait
```

Open the [local file client](http://127.0.0.1:18080/web/client/login) and sign in as
`alice` with `alice-pw-1` or `bob` with `bob-pw-1`. Alice can write to both
shares. Bob can read the team share. The fixture uses public test credentials
and a private Compose network for its internal hooks. Use it only for local testing.

The [admin console guide](docs/ADMIN.md) shows how to run the read-only admin
demo alongside it and describes the Linux systemd integration. The
[Pocket ID guide](docs/OIDC.md) covers browser sign-in for both consoles.

To run the protocol checks with Python 3 and Bash on the host, run these commands
in order. They change fixture state and stop or restart demo services.

```sh
./test.sh
python3 test_privileges.py
python3 test_webclient.py
python3 test_sessions.py
docker compose down
```

## License

Unified Files is licensed under [AGPL-3.0-only](LICENSE). See
[third-party notices](third_party/README.md) for dependency licenses.
The demo uses the upstream SFTPGo Community image. SFTPGo is developed by Nicola
Murino and contributors. [SFTPGo v2.7.6 source](https://github.com/drakkan/sftpgo/tree/v2.7.6)
