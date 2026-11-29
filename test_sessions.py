#!/usr/bin/env python3
"""Measure new operations on pre-existing SMB/SFTP connections; disposable stack only.

Run sequentially with the other suites. Reuses the HTTP suite's stdlib helpers.
Open file handles and in-flight transfer cancellation are not covered.
"""
import copy
import os
import select
import subprocess
import time
import unittest
import uuid

from test_webclient import (reload_fixture, write_state,
    Browser, FIXTURE, ORIGINAL, PAYLOAD, ROOT, STATE,
    apply_state, client, compose, hup, wait_for,
)


class Session:
    def __init__(self, *command):
        self.terminal, slave = os.openpty()
        try:
            self.process = subprocess.Popen(
                ["docker", "compose", "exec", "client", *command], cwd=ROOT,
                stdin=slave, stdout=slave, stderr=slave, close_fds=True,
            )
        finally:
            os.close(slave)
        self.pending = b""

    def command(self, command):
        suffix = uuid.uuid4().hex
        marker = ("DONE-" + suffix).encode()
        # Fragment the marker so an echoed command cannot match its output.
        message = command + "\n! printf 'DONE-%s\\n' " + suffix + "\n"
        os.write(self.terminal, message.encode())
        deadline = time.monotonic() + 10
        while marker not in self.pending:
            ready, _, _ = select.select([self.terminal], [], [], max(0, deadline - time.monotonic()))
            if not ready:
                raise AssertionError(f"interactive command timed out: {self.pending!r}")
            chunk = os.read(self.terminal, 65536)
            if not chunk:
                raise AssertionError(f"session closed: {self.pending!r}")
            self.pending += chunk
        output, _, self.pending = self.pending.partition(marker)
        return output.decode(errors="replace")

    def get(self, remote):
        destination = "/tmp/session-" + uuid.uuid4().hex + ".txt"
        output = self.command(f"get {remote} {destination}")
        return output, destination

    def close(self):
        if self.process.poll() is None:
            try:
                os.write(self.terminal, b"quit\n")
                self.process.wait(timeout=3)
            except (BrokenPipeError, subprocess.TimeoutExpired):
                self.process.terminate()
                self.process.wait(timeout=3)
        os.close(self.terminal)


class PersistentSessionTests(unittest.TestCase):
    def setUp(self):
        apply_state(copy.deepcopy(FIXTURE))
        hup(Browser().login())
        alice = Browser().login()
        self.assertEqual(alice.file("/team/session-revoke.txt", "POST", PAYLOAD)[0], 201)

    def revoke_bob(self):
        state = copy.deepcopy(FIXTURE)
        del state["folders"]["team"]["grants"]["bob"]
        apply_state(state)

    def test_smb_connection_and_close_denied_share(self):
        session = Session("smbclient", "-m", "SMB3", "//files/team", "-U", "bob%bob-pw-1")
        self.addCleanup(session.close)
        output, destination = session.get("session-revoke.txt")
        self.assertNotIn("NT_STATUS", output)
        self.assertEqual(client("cat", destination), PAYLOAD)
        self.revoke_bob()
        output, destination = session.get("session-revoke.txt")
        self.assertNotIn("NT_STATUS", output)
        self.assertEqual(client("cat", destination), PAYLOAD)
        print("\nOBSERVED: existing SMB tree can still read after grant removal and config reload", flush=True)
        compose("exec", "-T", "--user", "1000:1000", "files", "smbcontrol", "smbd", "close-denied-share", "team")
        # Message delivery is asynchronous; use fresh reads until disconnection.
        last = []
        def denied():
            try:
                output, _ = session.get("session-revoke.txt")
            except (AssertionError, BrokenPipeError):
                if session.process.poll() is not None:
                    last.append("connection closed")
                    return True
                raise
            last.append(output)
            return "NT_STATUS" in output
        wait_for(denied)
        self.assertRegex(last[-1], r"NT_STATUS_(NETWORK_NAME_DELETED|USER_SESSION_DELETED|ACCESS_DENIED|CONNECTION_DISCONNECTED|INVALID_HANDLE)|connection closed")
        # smbclient returns nonzero for a rejected fresh tree connection.
        rejected = subprocess.run(
            ["docker", "compose", "exec", "-T", "client", "smbclient", "-m", "SMB3",
             "//files/team", "-U", "bob%bob-pw-1", "-c", "ls"], cwd=ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10,
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertIn(b"NT_STATUS_ACCESS_DENIED", rejected.stdout)
        alice = client("smbclient", "-m", "SMB3", "//files/team", "-U", "alice%alice-pw-1", "-c", "ls")
        self.assertNotIn(b"NT_STATUS", alice)

    def test_sftp_connection_survives_hup_but_not_restart(self):
        session = Session("sshpass", "-p", "bob-pw-1", "sftp", "-oStrictHostKeyChecking=no",
                          "-oUserKnownHostsFile=/dev/null", "-P", "2022", "bob@sftpgo")
        self.addCleanup(session.close)
        output, destination = session.get("/team/session-revoke.txt")
        self.assertEqual(client("cat", destination), PAYLOAD)
        self.revoke_bob()
        output, destination = session.get("/team/session-revoke.txt")
        self.assertEqual(client("cat", destination), PAYLOAD)
        probe = Browser().login()
        hup(probe)
        output, destination = session.get("/team/session-revoke.txt")
        self.assertEqual(client("cat", destination), PAYLOAD)
        print("\nOBSERVED: existing SFTP session can still read after grant removal and SIGHUP", flush=True)
        compose("restart", "sftpgo")
        # OpenSSH can wait for interactive input after the transport closes.
        # Issue an operation and require its connection-closed error.
        with self.assertRaisesRegex(AssertionError, r"(?i)connection.*closed|broken pipe"):
            session.get("/team/session-revoke.txt")
        session.process.wait(timeout=10)
        wait_for(lambda: Browser().request("/web/client/login")[0] == 200)
        rejected = subprocess.run(
            ["docker", "compose", "exec", "-T", "client", "curl", "-sSfk", "-u", "bob:bob-pw-1",
             "sftp://sftpgo:2022/team/session-revoke.txt"], cwd=ROOT,
            stdout=subprocess.PIPE, stderr=subprocess.STDOUT, timeout=10,
        )
        self.assertNotEqual(rejected.returncode, 0)
        self.assertRegex(rejected.stdout, b"No such file|Permission denied")
        Browser().login()


if __name__ == "__main__":
    try:
        unittest.main(verbosity=2)
    finally:
        write_state(ORIGINAL)
        reload_fixture()
        compose("kill", "-s", "HUP", "sftpgo")
