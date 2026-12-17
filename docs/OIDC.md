# Pocket ID browser sign-in

## Admin console setup

Register a confidential Pocket ID client with the exact redirect URI
`https://admin.example.com/auth/callback`. Enable PKCE. Choose the
Pocket ID `admin` group under the client's **Allowed User Groups** and confirm
the token's `groups` claim contains the exact group name. Set these values for
the `unified-admin` service with a systemd drop-in.

```ini
[Service]
Environment=ADMIN_OIDC_ISSUER=https://id.example.com
Environment=ADMIN_OIDC_PUBLIC_URL=https://admin.example.com
Environment=ADMIN_OIDC_CLIENT_ID=<admin-client-id>
Environment=ADMIN_OIDC_ALLOWED_GROUPS=admin
LoadCredential=oidc-client-secret:/etc/unified-admin/oidc-client-secret
Environment=ADMIN_OIDC_CLIENT_SECRET_FILE=%d/oidc-client-secret
```

Keep the source secret file root-owned with mode 0600. Use comma-separated
exact group names for multiple approved groups. The app requests the `groups`
scope and authorizes against the verified ID token. Installations that need
individual exceptions can add exact subjects through
`ADMIN_OIDC_ALLOWED_SUBJECTS`. [Pocket ID scopes and claims](https://pocket-id.org/docs/guides/scopes-and-claims)

The proxy must preserve the
public Host header and set `X-Forwarded-Proto: https`. Set `ADMIN_TRUSTED_PROXY` to the reverse proxy's
peer IP and allow browser traffic only through the HTTPS frontend. Direct TLS also works.

With the drop-in installed, run `systemctl daemon-reload` and restart
`unified-admin`. Open the public URL, sign in using the approved Pocket ID
identity, and verify that the other file identity is denied. Admin sign-out revokes the application session and then, when the provider
publishes an `end_session_endpoint`, ends the Pocket ID session too, which signs
the browser out of the provider's other apps. Add
`https://admin.example.com/` to the client's logout callback URLs so Pocket ID
returns to the login screen.

For the reverse direction, set the client's back-channel logout URL to
`https://admin.example.com/auth/backchannel-logout`. When the Pocket ID session
ends, for example by signing out in another app, Pocket ID posts a signed logout
token there and the admin sessions of that Pocket ID session end at once.
Sessions live in memory, so a restart ends them all. Switch accounts in Pocket ID or use separate browser profiles to test
another identity.

OIDC mode exposes only the OIDC sign-in route and checks the configured HTTPS
origin. The callback uses PKCE, one-use browser-bound state, nonce, and verified
ID token claims before issuing the existing eight-hour admin session. Membership changes take effect on the next sign-in. Restart the admin to
revoke existing in-memory sessions immediately. For operator
recovery, keep the existing private credential file. Restore password mode on
a private listener by removing the OIDC drop-in, reloading systemd, and
restarting the admin.

## File WebClient setup

Register a separate confidential Pocket ID client with the exact redirect URI
`https://files.example.com/web/oidc/redirect`. SFTPGo Community 2.7.6 sends
state and nonce and requires a confidential client secret. Leave the Pocket ID
PKCE toggle off for this client because this SFTPGo version sends no PKCE
challenge. Restrict the client to the intended file users in Pocket ID.

Add a per-user Pocket ID custom claim called `unified_files_account` with the
case-sensitive local file username. Check each user's ID token in
the client's OIDC Data Preview with the `profile` scope. Record the exact
`iss` and each `sub` from that client. [Pocket ID scopes and claims](https://pocket-id.org/docs/guides/scopes-and-claims)

In the management-enabled admin console, open **Users → Details → Edit** for
each existing file account. Enter the exact issuer URL (`iss`) and subject ID
(`sub`) from the WebClient client's OIDC Data Preview, then choose **Review
changes → Apply changes**. The console rejects a link already assigned to
another account. Clear both fields and apply to unlink.

Keep `CONTROL_LISTEN` on the private loopback address. In SFTPGo's
`data_provider`, add `"pre_login_hook": "http://127.0.0.1:18081/oidc/pre-login"`.
Keep the external-auth hook and scope 0. The hook accepts OIDC logins from
loopback and matches the verified issuer and subject to an existing, exact
local username before projecting current grants. Keep SFTPGo IDP login event
rules disabled so every OIDC login goes through the hook.

Merge this into the existing WebClient HTTP binding. Store the SFTPGo client
secret separately in a private file readable by its service user.

```json
{
  "enable_web_admin": false,
  "enable_web_client": true,
  "enable_rest_api": false,
  "disabled_login_methods": 8,
  "proxy_allowed": ["<reverse-proxy-peer-ip>"],
  "oidc": {
    "client_id": "<webclient-client-id>",
    "client_secret_file": "/etc/sftpgo/oidc-client-secret",
    "config_url": "https://id.example.com",
    "redirect_base_url": "https://files.example.com",
    "username_field": "unified_files_account",
    "scopes": ["openid", "profile"],
    "custom_fields": ["iss", "sub"]
  }
}
```

The login flag disables the WebClient password form. Behind a reverse proxy, use its peer IP in `proxy_allowed` and have it set `X-Forwarded-Proto: https`.
Limit access to the plain HTTP backend to the proxy. For direct TLS, omit
`proxy_allowed`. Keep SFTPGo token validation. Applying a link change uses the same service
restart as a grant change, so active file sessions are revoked. Deleting a
local account removes its link.

SFTPGo fetches issuer discovery at startup. If discovery fails, the shared
worker cannot start, including SFTP and WebDAV. Test cold starts, issuer
outages, and management applies in staging before enabling this on the shared
production worker. Test the intended identities from a cold worker, cross-account
denials, concurrent native clients, and grant revocation. To roll back, restore
the previous SFTPGo binding and pre-login setting and restart SFTPGo. [SFTPGo 2.7.6 OIDC implementation](https://github.com/drakkan/sftpgo/blob/v2.7.6/internal/httpd/oidc.go)
