#!/usr/bin/env python3
"""Integration checks for the privileged Samba boundary; run on the local spike."""
import json
import base64
from pathlib import Path
import subprocess
import unittest

ROOT = Path(__file__).resolve().parent


def execute(service, *args, payload=None, user=None):
    command = ['docker', 'compose', 'exec', '-T']
    if user:
        command += ['--user', user]
    return subprocess.run(command + [service, *args], input=payload, cwd=ROOT,
                          capture_output=True, timeout=15)


class PrivilegeTests(unittest.TestCase):
    def test_daemon_credentials(self):
        for service in ['files', 'sftpgo']:
            with self.subTest(service=service):
                result = execute(service, 'cat', '/proc/1/status')
                self.assertEqual(result.returncode, 0, result.stderr)
                status = result.stdout.decode().splitlines()
                for kind in ['Uid:', 'Gid:']:
                    values = next(line.split()[1:] for line in status if line.startswith(kind))
                    self.assertEqual(values, ['1000'] * 4)
                groups = next(line.split()[1:] for line in status if line.startswith('Groups:'))
                self.assertTrue(set(groups) <= {'1000'}, groups)

    def test_samba_workers_are_unprivileged(self):
        script = """import json
from pathlib import Path
records=[]
for process in Path('/proc').iterdir():
    if not process.name.isdigit(): continue
    try:
        if not (process/'comm').read_text().startswith('smbd'): continue
        lines=(process/'status').read_text().splitlines()
    except FileNotFoundError: continue
    record={line.split(':')[0]: line.split()[1:] for line in lines if line.startswith(('Uid:', 'Gid:', 'Groups:', 'CapEff:'))}
    records.append(record)
print(json.dumps(records))
"""
        result = execute('files', 'python3', '-c', script)
        self.assertEqual(result.returncode, 0, result.stderr)
        records = json.loads(result.stdout)
        self.assertTrue(records)
        for record in records:
            self.assertEqual(record['Uid'], ['1000'] * 4)
            self.assertEqual(record['Gid'], ['1000'] * 4)
            self.assertTrue(set(record['Groups']) <= {'1000'})
            self.assertEqual(int(record['CapEff'][0], 16), 0)

    def test_password_rotation_and_account_removal(self):
        from test_webclient import STATE, apply_state, compose, reload_fixture, write_state
        original = STATE.read_bytes()
        fixture = json.loads(original)
        try:
            fixture['users']['bob']['password'] = 'bob-rotated-pw'
            apply_state(fixture)
            for password, accepted in [('bob-pw-1', False), ('bob-rotated-pw', True)]:
                result = execute('client', 'smbclient', '//files/team', '-U', 'bob%' + password, '-c', 'ls')
                self.assertEqual(result.returncode == 0, accepted, result.stdout + result.stderr)
            del fixture['users']['bob']
            for folder in fixture['folders'].values():
                folder['grants'].pop('bob', None)
            apply_state(fixture)
            self.assertNotEqual(execute('files', 'getent', 'passwd', 'bob').returncode, 0)
            self.assertNotEqual(execute('files', 'pdbedit', '-L', '-u', 'bob', user='1000:1000').returncode, 0)
            managed = execute('files', 'cat', '/var/lib/unified-files-helper/users.json')
            self.assertNotIn('bob', json.loads(managed.stdout))
        finally:
            write_state(original)
            reload_fixture()
            compose('kill', '-s', 'HUP', 'sftpgo')

    def test_helper_refuses_hostile_state_without_changes(self):
        snapshot_args = ('sha256sum', '/etc/passwd', '/etc/group',
                         '/etc/samba/managed.conf', '/var/lib/unified-samba/private/passdb.tdb',
                         '/var/lib/unified-files-helper/users.json')
        before = execute('files', *snapshot_args)
        self.assertEqual(before.returncode, 0, before.stderr)
        invalid = [
            {'users': {'files': {'password': 'x'}}, 'folders': {}},
            {'users': {'root': {'password': 'x'}}, 'folders': {}},
            {'users': {'daemon': {'password': 'x'}}, 'folders': {}},
            {'users': {'eve\nadmin users = root': {'password': 'x'}}, 'folders': {}},
            {'users': {'eve': {'password': 'x\ny'}}, 'folders': {}},
            {'users': {}, 'folders': {'../escape': {'grants': {}}}},
            {'users': {}, 'folders': {'Global': {'grants': {}}}},
            {'users': {}, 'folders': {'homes': {'grants': {}}}},
            {'users': {}, 'folders': {'printers': {'grants': {}}}},
            {'users': {}, 'folders': {'team': {'grants': {'unknown': 'rw'}}}},
            {'users': {'eve': {'password': 'x'}}, 'folders': {'team': {'grants': {'eve': '*'}}}},
            {'users': {}, 'folders': {}, 'command': 'touch /srv/files/root-owned'},
        ]
        # Exercise the actual state validator inside the new bounded envelope.
        # Credentials are synthetic shape-valid values, never real accounts.
        credential = {'salt': '00' * 32, 'hash': '00' * 32,
                      'iterations': 600000,
                      'sealed_nt': base64.b64encode(bytes(44)).decode()}
        payloads = []
        for state in invalid:
            for user in state.get('users', {}).values():
                user['credential'] = credential
                # Retain an explicit multiline password to test its rejection;
                # other invalid cases should reach their name/grant validators.
                if '\n' not in user.get('password', ''):
                    user.pop('password', None)
            payloads.append(json.dumps({'state': state, 'nt_hashes': {
                name: '00' * 16 for name in state.get('users', {})}}).encode())
        payloads += [b'{} {}', b'{']
        for payload in payloads:
            with self.subTest(payload=payload):
                result = execute('files', '/usr/local/bin/control', 'samba-apply', payload=payload)
                self.assertNotEqual(result.returncode, 0, result.stdout)
                after = execute('files', *snapshot_args)
                self.assertEqual(after.returncode, 0, after.stderr)
                self.assertEqual(after.stdout, before.stdout)

    def test_unprivileged_helper_cannot_administer_accounts(self):
        result = execute('files', '/usr/local/bin/control', 'samba-apply',
                         user='1000:1000', payload=b'{"state":{"users":{},"folders":{}},"nt_hashes":{}}')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'requires root', result.stderr)
        result = execute('files', '/usr/local/bin/control', 'apply')
        self.assertNotEqual(result.returncode, 0)
        self.assertIn(b'must run as UID/GID 1000', result.stderr)


if __name__ == '__main__':
    unittest.main(verbosity=2)
