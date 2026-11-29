#!/bin/bash
# Protocol integration checks. Run on the host with ./test.sh.
set -u
cd "$(dirname "$0")"
pass=0; fail=0
c() { docker compose exec -T client sh -c "$1" 2>&1; }
ok()   { if out=$(c "$2"); then echo "PASS  $1"; pass=$((pass+1)); else echo "FAIL  $1"; echo "$out" | sed 's/^/      /' | tail -5; fail=$((fail+1)); fi; }
# deny NAME PATTERN CMD: CMD must fail AND its output must match PATTERN,
# so a broken stack can't pass as "access denied".
deny() { out=$(c "$3"); rc=$?
  if [ $rc -ne 0 ] && echo "$out" | grep -qE "$2"; then echo "PASS  $1  [$(echo "$out" | grep -oE "$2" | head -1)]"; pass=$((pass+1))
  else echo "FAIL  $1 (expected /$2/, rc=$rc)"; echo "$out" | sed 's/^/      /' | tail -5; fail=$((fail+1)); fi; }

SMB='smbclient -m SMB3'
smb_ok() { echo "out=\$($SMB //files/$1 -U $2 -c '$3' 2>&1); echo \"\$out\"; ! echo \"\$out\" | grep -q NT_STATUS"; }
SFTP='curl -sS -f -k --connect-timeout 5'
DAV='curl -sS -f --connect-timeout 5'

# A host bind mount can briefly expose an incomplete file after a rename.
reload_fixture='curl -sSf --max-time 5 --retry 10 --retry-connrefused --retry-delay 1 --request POST http://files:8080/reload'

original_state=$(mktemp /tmp/unified-files-state.XXXXXX)
cp state/state.json "$original_state"
cleanup() {
  rc=$?
  cp "$original_state" state/state.json.tmp && mv state/state.json.tmp state/state.json || rc=1
  docker compose start files >/dev/null 2>&1 || rc=1
  c "$reload_fixture" >/dev/null || rc=1
  docker compose kill -s HUP sftpgo >/dev/null 2>&1 || rc=1
  rm -f "$original_state"
  exit "$rc"
}
trap cleanup EXIT
trap 'exit 130' INT
trap 'exit 143' TERM

echo "== one password, same content, every protocol"
c 'echo "written over smb by alice" > /tmp/a.txt'
ok   "alice writes team/hello.txt over SMB"        "$(smb_ok team alice%alice-pw-1 'put /tmp/a.txt hello.txt')"
ok   "bob reads it over SFTP"                      "$SFTP -u bob:bob-pw-1 sftp://sftpgo:2022/team/hello.txt | grep -q 'by alice'"
ok   "bob reads it over WebDAV"                    "$DAV -u bob:bob-pw-1 http://sftpgo:10080/team/hello.txt | grep -q 'by alice'"
c 'echo "written over sftp by alice" > /tmp/b.txt'
ok   "alice writes team/from-sftp.txt over SFTP"   "$SFTP -u alice:alice-pw-1 -T /tmp/b.txt sftp://sftpgo:2022/team/from-sftp.txt"
ok   "bob reads it over SMB"                       "$SMB //files/team -U bob%bob-pw-1 -c 'get from-sftp.txt /tmp/got.txt' && grep -q 'by alice' /tmp/got.txt"
ok   "alice writes team/from-dav.txt over WebDAV"  "$DAV -u alice:alice-pw-1 -T /tmp/b.txt http://sftpgo:10080/team/from-dav.txt"

echo "== one owner on disk"
owners=$(docker compose exec -T files sh -c 'stat -c "%U:%G" /srv/files/team/*' | sort -u | tr '\n' ' ')
if [ "$owners" = "files:files " ]; then echo "PASS  every file owned by files:files"; pass=$((pass+1)); else echo "FAIL  owners: $owners"; fail=$((fail+1)); fi

echo "== permissions match across protocols"
deny "bob (ro) cannot write over SMB" 'NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE)'              "$(smb_ok team bob%bob-pw-1 'put /tmp/a.txt bob.txt')"
deny "bob (ro) cannot write over SFTP" 'Permission denied|error: 403'             "$SFTP -u bob:bob-pw-1 -T /tmp/a.txt sftp://sftpgo:2022/team/bob.txt"
deny "bob (ro) cannot write over WebDAV" 'Permission denied|error: 403'           "$DAV -u bob:bob-pw-1 -T /tmp/a.txt http://sftpgo:10080/team/bob.txt"
deny "bob cannot open alice-private over SMB" 'NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE)'      "$(smb_ok alice-private bob%bob-pw-1 'ls')"
deny "bob cannot list alice-private over SFTP" 'No such file|error: 40[34]|Permission denied'     "$SFTP -u bob:bob-pw-1 sftp://sftpgo:2022/alice-private/"
deny "bob cannot list alice-private over WebDAV" 'No such file|error: 40[34]|Permission denied'   "$DAV -u bob:bob-pw-1 -X PROPFIND http://sftpgo:10080/alice-private/"
ok   "alice can use alice-private over SFTP"       "$SFTP -u alice:alice-pw-1 -T /tmp/a.txt sftp://sftpgo:2022/alice-private/mine.txt"

echo "== bad credentials"
deny "wrong password over SMB" 'NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE)'                     "$(smb_ok team alice%nope 'ls')"
deny "wrong password over SFTP" 'Authentication failure|error: 401'                    "$SFTP -u alice:nope sftp://sftpgo:2022/team/"
deny "wrong password over WebDAV" 'Authentication failure|error: 401'                  "$DAV -u alice:nope -X PROPFIND http://sftpgo:10080/team/"
deny "unknown user over SFTP" 'Authentication failure|error: 401'                      "$SFTP -u mallory:x sftp://sftpgo:2022/"

echo "== SFTPGo admin surfaces are off"
deny "WebAdmin unreachable" 'Couldn.t connect|returned error: 404'                        "$DAV http://sftpgo:8080/web/admin/login"
deny "REST API unreachable" 'Couldn.t connect|returned error: 404'                        "$DAV http://sftpgo:8080/api/v2/token"
ok   "WebClient login available"                    "curl -sS -o /dev/null -w '%{http_code}' http://sftpgo:8080/web/client/login | grep -qx 200"

echo "== revoke bob's access in the one state file"
python3 - <<'PYTHON'
import json
from pathlib import Path
p = Path("state/state.json")
s = json.loads(p.read_text())
del s["folders"]["team"]["grants"]["bob"]
temporary = p.with_suffix(".json.tmp")
temporary.write_text(json.dumps(s, indent=2) + "\n")
temporary.replace(p)
PYTHON
ok   "control plane reloads"                       "$reload_fixture"
# The Compose workers run in separate containers, so send SIGHUP through Compose.
docker compose kill -s HUP sftpgo >/dev/null 2>&1; sleep 1
deny "bob lost team over SMB" 'NT_STATUS_(ACCESS_DENIED|LOGON_FAILURE)'                      "$(smb_ok team bob%bob-pw-1 'ls')"
deny "bob lost team over SFTP" 'No such file|error: 40[34]|Permission denied'                     "$SFTP -u bob:bob-pw-1 sftp://sftpgo:2022/team/"
deny "bob lost team over WebDAV" 'No such file|error: 40[34]|Permission denied'                   "$DAV -u bob:bob-pw-1 -X PROPFIND http://sftpgo:10080/team/"

echo "== add a new folder in the one state file"
cat > state/state.json.tmp <<'JSON'
{
  "users": {"alice": {"password": "alice-pw-1"}, "bob": {"password": "bob-pw-1"}},
  "folders": {
    "team":          {"grants": {"alice": "rw"}},
    "alice-private": {"grants": {"alice": "rw"}},
    "projects":      {"grants": {"bob": "rw"}}
  }
}
JSON
mv state/state.json.tmp state/state.json
ok   "control plane reloads"                       "$reload_fixture"
docker compose kill -s HUP sftpgo >/dev/null 2>&1; sleep 1
c 'echo "new folder, written over sftp by bob" > /tmp/c.txt'
ok   "bob writes projects/plan.txt over SFTP"      "$SFTP -u bob:bob-pw-1 -T /tmp/c.txt sftp://sftpgo:2022/projects/plan.txt"
ok   "bob reads it over SMB"                       "$SMB //files/projects -U bob%bob-pw-1 -c 'get plan.txt /tmp/p.txt' && grep -q 'by bob' /tmp/p.txt"
ok   "bob reads it over WebDAV"                    "$DAV -u bob:bob-pw-1 http://sftpgo:10080/projects/plan.txt | grep -q 'by bob'"
deny "alice cannot see projects over SFTP" 'No such file|error: 40[34]|Permission denied'         "$SFTP -u alice:alice-pw-1 sftp://sftpgo:2022/projects/"

echo "== revoke without touching SFTPGo (hook only, no SIGHUP)"
ok   "bob uses projects over WebDAV (warms cache)"  "$DAV -u bob:bob-pw-1 -X PROPFIND http://sftpgo:10080/projects/"
ok   "bob uses projects over SFTP"                  "$SFTP -u bob:bob-pw-1 sftp://sftpgo:2022/projects/"
python3 - <<'PYTHON'
import json
from pathlib import Path
p = Path("state/state.json")
s = json.loads(p.read_text())
s["folders"]["projects"]["grants"] = {}
temporary = p.with_suffix(".json.tmp")
temporary.write_text(json.dumps(s, indent=2) + "\n")
temporary.replace(p)
PYTHON
ok   "control plane reloads"                        "$reload_fixture"
deny "bob lost projects over SMB" 'NT_STATUS_(ACCESS_DENIED|BAD_NETWORK_NAME)' "$(smb_ok projects bob%bob-pw-1 'ls')"
deny "bob lost projects over SFTP" 'No such file'  "$SFTP -u bob:bob-pw-1 sftp://sftpgo:2022/projects/"
deny "WebDAV denied bob right after revocation" 'error: 40[34]' "$DAV -u bob:bob-pw-1 -X PROPFIND http://sftpgo:10080/projects/"
echo "      waiting 65s for the WebDAV user cache to expire..."; sleep 65
deny "bob lost projects over WebDAV after cache expiry" 'error: 40[34]' "$DAV -u bob:bob-pw-1 -X PROPFIND http://sftpgo:10080/projects/"

echo "== SFTPGo keeps no state: restart it, logins still work"
docker compose restart sftpgo >/dev/null 2>&1; sleep 3
ok   "alice reads team after SFTPGo restart"       "$SFTP -u alice:alice-pw-1 sftp://sftpgo:2022/team/hello.txt | grep -q 'by alice'"

echo "== control plane down: fail closed"
docker compose stop files >/dev/null 2>&1
deny "SFTP login refused without control plane" 'Authentication failure'   "$SFTP -u alice:alice-pw-1 sftp://sftpgo:2022/team/"
deny "WebDAV login refused without control plane (fresh user)" 'error: 401' "$DAV -u bob:bob-pw-1 -X PROPFIND http://sftpgo:10080/"
docker compose start files >/dev/null 2>&1

echo; echo "$pass passed, $fail failed"
[ "$fail" -eq 0 ]
