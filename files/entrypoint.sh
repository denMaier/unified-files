#!/bin/sh
set -e
umask 0007
# Mounted data and generated-dump directories must already belong to 1000:1000.
# The entrypoint never creates/chowns anything on the shared data mount.
touch /etc/samba/managed.conf
chmod 0644 /etc/samba/managed.conf
setpriv --reuid=1000 --regid=1000 --clear-groups control apply
setpriv --reuid=1000 --regid=1000 --clear-groups smbd --foreground --no-process-group --debug-stdout &
exec setpriv --reuid=1000 --regid=1000 --clear-groups control
