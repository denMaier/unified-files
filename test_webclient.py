#!/usr/bin/env python3
"""HTTP integration tests for SFTPGo 2.7.6 WebClient. Run after compose up.

Uses only Python's standard library. The stack and state must be disposable;
this suite changes grants and stops containers, then restores the original state.
Do not run concurrently with test.sh.
"""
import copy
import html
import http.cookiejar
import json
from pathlib import Path
import re
import subprocess
import time
import unittest
import uuid
import urllib.error
import urllib.parse
import urllib.request

ROOT = Path(__file__).resolve().parent
STATE = ROOT / "state/state.json"
BASE = "http://127.0.0.1:18080"
ORIGINAL = STATE.read_bytes()
FIXTURE = json.loads(ORIGINAL)
PAYLOAD = b"same content from the WebClient\n"


def compose(*args):
    result = subprocess.run(
        ["docker", "compose", *args], cwd=ROOT,
        stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=40,
    )
    if result.returncode:
        raise RuntimeError(result.stdout.decode(errors="replace"))
    return result.stdout


def client(*args):
    return compose("exec", "-T", "client", *args)


class NoRedirect(urllib.request.HTTPRedirectHandler):
    def redirect_request(self, req, fp, code, msg, headers, newurl):
        return None


class Browser:
    def __init__(self):
        self.cookies = http.cookiejar.CookieJar()
        self.opener = urllib.request.build_opener(
            urllib.request.ProxyHandler({}), NoRedirect(),
            urllib.request.HTTPCookieProcessor(self.cookies),
        )
        self.csrf = ""

    def request(self, path, method="GET", data=None, form=None, csrf=True):
        headers = {}
        if form is not None:
            data = urllib.parse.urlencode(form).encode()
            headers["Content-Type"] = "application/x-www-form-urlencoded"
        if csrf and self.csrf:
            headers["X-CSRF-TOKEN"] = self.csrf
        req = urllib.request.Request(BASE + path, data, headers, method=method)
        try:
            response = self.opener.open(req, timeout=8)
        except urllib.error.HTTPError as exc:
            response = exc
        with response:
            return response.status, response.headers, response.read()

    def login(self, username="alice", password="alice-pw-1", success=True):
        status, _, body = self.request("/web/client/login")
        assert status == 200, f"login page returned {status}"
        match = re.search(rb'name="_form_token" value="([^"]+)"', body)
        assert match, "login form has no CSRF token"
        status, headers, _ = self.request("/web/client/login", "POST", form={
            "username": username, "password": password,
            "_form_token": html.unescape(match[1].decode()),
        })
        if not success:
            assert status == 200, f"failed login returned unexpected status {status}"
            assert self.request("/web/client/ping")[0] == 302, "failed login created a session"
            return self
        assert status == 302 and headers.get("Location") == "/web/client/files", (
            f"login failed: status={status}, location={headers.get('Location')}"
        )
        status, _, body = self.request("/web/client/files")
        assert status == 200, f"file page returned {status}"
        match = re.search(rb"'X-CSRF-TOKEN':\s*'([^']+)'", body)
        assert match, "file page has no CSRF token"
        self.csrf = html.unescape(match[1].decode())
        return self

    def file(self, path, method="GET", data=None, csrf=True):
        return self.request("/web/client/file?" + urllib.parse.urlencode({"path": path}),
                            method, data=data, csrf=csrf)


def wait_for(check):
    deadline = time.monotonic() + 10
    while time.monotonic() < deadline:
        try:
            if check():
                return
        except (OSError, urllib.error.URLError, RuntimeError):
            pass
        time.sleep(0.1)
    raise AssertionError("timed out waiting for the stack to become ready")


def write_state(data):
    temporary = STATE.with_suffix(".json.tmp")
    temporary.write_bytes(data)
    temporary.replace(STATE)


def reload_fixture():
    # A host bind mount can briefly expose an incomplete file after a rename.
    return client("curl", "-sSf", "--max-time", "5", "--retry", "5",
                  "--retry-connrefused", "--retry-delay", "1",
                  "--request", "POST", "http://files:8080/reload")


def apply_state(state):
    write_state((json.dumps(state, indent=2) + "\n").encode())
    reload_fixture()


def hup(probe):
    compose("kill", "-s", "HUP", "sftpgo")
    # Wait for observed invalidation, rather than assuming the signal is applied.
    wait_for(lambda: probe.request("/web/client/ping")[0] == 302)
    wait_for(lambda: Browser().request("/web/client/login")[0] == 200)


class WebClientTests(unittest.TestCase):
    def setUp(self):
        apply_state(copy.deepcopy(FIXTURE))
        hup(Browser().login())

    def test_cross_protocol_overwrite(self):
        name = 'overwrite-' + uuid.uuid4().hex + '.txt'
        local = '/tmp/' + name
        path = '/team/' + name
        try:
            self.assertEqual(Browser().login().file(path, 'POST', PAYLOAD)[0], 201)
            self.assertEqual(compose('exec', '-T', 'files', 'stat', '-c', '%a', '/srv/files' + path).strip(), b'660')
            client('sh', '-c', 'printf replacement > ' + local)
            output = client('smbclient', '//files/team', '-U', 'alice%alice-pw-1', '-c', 'put ' + local + ' ' + name)
            self.assertNotIn(b'NT_STATUS', output)
            self.assertEqual(Browser().login().file(path)[2], b'replacement')
            for url in ['sftp://sftpgo:2022', 'http://sftpgo:10080']:
                client('curl', '-sSfk', '-u', 'alice:alice-pw-1', '-T', local, url + path)
                self.assertEqual(Browser().login().file(path)[2], b'replacement')
        finally:
            Browser().login().file(path, 'DELETE')
            client('rm', '-f', local)

    def test_shared_content_and_owner(self):
        alice = Browser().login()
        bob = Browser().login("bob", "bob-pw-1")
        self.assertEqual(alice.file("/team/from-webclient.txt", "POST", PAYLOAD)[0], 201)
        self.assertEqual(bob.file("/team/from-webclient.txt")[2], PAYLOAD)
        self.assertEqual(client("curl", "-sSf", "-k", "-u", "bob:bob-pw-1",
                                "sftp://sftpgo:2022/team/from-webclient.txt"), PAYLOAD)
        self.assertEqual(client("curl", "-sSf", "-u", "bob:bob-pw-1",
                                "http://sftpgo:10080/team/from-webclient.txt"), PAYLOAD)
        smb = client("smbclient", "-m", "SMB3", "//files/team", "-U", "bob%bob-pw-1",
                     "-c", "get from-webclient.txt /tmp/webclient-read.txt")
        self.assertNotIn(b"NT_STATUS", smb)
        self.assertEqual(client("cat", "/tmp/webclient-read.txt"), PAYLOAD)
        self.assertEqual(compose("exec", "-T", "files", "stat", "-c", "%U:%G",
                                 "/srv/files/team/from-webclient.txt").strip(), b"files:files")
        client("curl", "-sSf", "-u", "alice:alice-pw-1", "-T", "/tmp/webclient-read.txt",
               "http://sftpgo:10080/team/to-webclient.txt")
        # External auth updates the in-memory user signature; a subsequent
        # login over another protocol can therefore invalidate an older cookie.
        bob = Browser().login("bob", "bob-pw-1")
        self.assertEqual(bob.file("/team/to-webclient.txt")[2], PAYLOAD)

    def test_permissions_and_csrf(self):
        alice = Browser().login()
        bob = Browser().login("bob", "bob-pw-1")
        self.assertEqual(bob.file("/team/bob-browser.txt", "POST", PAYLOAD)[0], 403)
        self.assertIn(bob.request("/web/client/dirs?path=/alice-private")[0], (403, 404))
        self.assertEqual(alice.file("/alice-private/browser.txt", "POST", PAYLOAD)[0], 201)
        self.assertEqual(alice.file("/team/no-csrf.txt", "POST", PAYLOAD, csrf=False)[0], 403)
        self.assertEqual(Browser().request("/web/client/files")[0], 302)

    def test_bad_credentials(self):
        Browser().login("alice", "wrong-password", success=False)
        Browser().login("mallory", "unknown-password", success=False)

    def test_account_changes_and_admin_surfaces_blocked(self):
        alice = Browser().login()
        for path in ("/web/admin/login", "/web/admin/setup", "/api/v2/token", "/api/v2/users"):
            with self.subTest(path=path):
                self.assertEqual(alice.request(path)[0], 404)
        for path in ("/web/client/changepwd", "/web/client/shares", "/web/client/mfa"):
            with self.subTest(path=path):
                self.assertEqual(alice.request(path)[0], 403)
        self.assertEqual(alice.request("/web/client/changepwd", "POST", form={
            "_form_token": alice.csrf, "current_password": "alice-pw-1",
            "new_password1": "must-not-be-set", "new_password2": "must-not-be-set",
        })[0], 403)
        self.assertEqual(alice.request("/web/client/profile", "POST", form={
            "_form_token": alice.csrf,
            "email": "must-not-be-set@example.invalid", "public_keys": "invalid-key",
            "allow_api_key_auth": "on", "tls_certs": "invalid-cert",
        })[0], 403)
        Browser().login()  # original password still works

    def test_grant_revocation_needs_provider_reload(self):
        alice = Browser().login()
        self.assertEqual(alice.file("/team/revoke-browser.txt", "POST", PAYLOAD)[0], 201)
        bob = Browser().login("bob", "bob-pw-1")
        self.assertEqual(bob.file("/team/revoke-browser.txt")[2], PAYLOAD)
        state = copy.deepcopy(FIXTURE)
        del state["folders"]["team"]["grants"]["bob"]
        apply_state(state)
        # A measured limitation: the hook is not consulted on an existing cookie.
        self.assertEqual(bob.file("/team/revoke-browser.txt")[0], 200,
                         "behavior changed: revisit hook-only revocation limitation")
        print("\nOBSERVED: hook-only grant revocation leaves the existing browser session authorized", flush=True)
        hup(bob)
        self.assertEqual(bob.file("/team/revoke-browser.txt")[0], 302)
        bob = Browser().login("bob", "bob-pw-1")
        self.assertIn(bob.file("/team/revoke-browser.txt")[0], (403, 404))
        Browser().login()  # unrelated user can log in again

    def test_deleted_user_cannot_reauthenticate_after_reload(self):
        bob = Browser().login("bob", "bob-pw-1")
        state = copy.deepcopy(FIXTURE)
        del state["users"]["bob"]
        for folder in state["folders"].values():
            folder["grants"].pop("bob", None)
        apply_state(state)
        hup(bob)
        Browser().login("bob", "bob-pw-1", success=False)

    def test_control_plane_outage(self):
        alice = Browser().login()
        self.assertEqual(alice.file("/team/outage-browser.txt", "POST", PAYLOAD)[0], 201)
        compose("stop", "files")
        try:
            Browser().login(success=False)
            # Existing sessions are a separate availability/security contract.
            self.assertEqual(alice.file("/team/outage-browser.txt")[2], PAYLOAD)
            print("\nOBSERVED: existing browser session survives control-plane outage; new login is refused", flush=True)
            hup(alice)
            self.assertEqual(alice.file("/team/outage-browser.txt")[0], 302)
            Browser().login(success=False)
        finally:
            compose("start", "files")
            wait_for(lambda: reload_fixture() == b"ok\n")

    def test_other_protocol_login_invalidates_cookie(self):
        alice = Browser().login()
        client("curl", "-sSf", "-u", "alice:alice-pw-1", "-X", "PROPFIND",
               "http://sftpgo:10080/")
        self.assertEqual(alice.request("/web/client/ping")[0], 302)
        Browser().login()

    def test_restart_preserves_generated_bootstrap_and_login(self):
        alice = Browser().login()
        compose("restart", "sftpgo")
        wait_for(lambda: Browser().request("/web/client/login")[0] == 200)
        self.assertEqual(alice.request("/web/client/ping")[0], 302)
        Browser().login()


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        # Restore both disk state and running daemons, even after assertions fail.
        write_state(ORIGINAL)
        compose("start", "files")
        wait_for(lambda: reload_fixture() == b"ok\n")
        compose("kill", "-s", "HUP", "sftpgo")
