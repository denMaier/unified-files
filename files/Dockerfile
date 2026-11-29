FROM golang:1.27-bookworm AS build
WORKDIR /src
COPY control/ .
RUN CGO_ENABLED=0 go build -o /control .

FROM debian:bookworm-slim
RUN apt-get update && apt-get install -y --no-install-recommends samba samba-vfs-modules sudo util-linux \
 && rm -rf /var/lib/apt/lists/* \
 && groupadd -g 1000 files && useradd -u 1000 -g files -M -s /usr/sbin/nologin files
# Docker copies these initial directory owners into fresh named volumes.
# This is image provisioning, never a runtime chown of mounted data.
RUN install -d -o 1000 -g 1000 -m 0770 /srv/files /srv/control /var/lib/unified-control /var/lib/unified-samba /var/lib/unified-samba/private /var/lib/unified-samba/state /var/lib/unified-samba/cache /var/lib/unified-samba/locks /var/lib/unified-samba/run /var/lib/unified-samba/ncalrpc \
 && printf '%s\n' 'files ALL=(root) NOPASSWD: /usr/local/bin/control samba-apply' > /etc/sudoers.d/unified-files \
 && chmod 0440 /etc/sudoers.d/unified-files
COPY files/smb.conf /etc/samba/smb.conf
COPY files/entrypoint.sh /entrypoint.sh
COPY --from=build /control /usr/local/bin/control
ENTRYPOINT ["/entrypoint.sh"]
