# Third-party software

- SFTPGo Community v2.7.6 by Nicola Murino and contributors provides SFTP,
  WebDAV, and browser file access. The demo pulls the official upstream image.
  SFTPGo's source is AGPL-3.0-only with [additional terms](sftpgo-v2.7.6.NOTICE).
  [Corresponding source for v2.7.6](https://github.com/drakkan/sftpgo/tree/v2.7.6).
  Keep the browser credits and point the source link at the matching version
  when changing the SFTPGo dependency. Its proprietary WebAdmin and WebClient
  theme stays within upstream SFTPGo.
- Samba provides SMB and is installed from Debian packages in the local demo.
  [Samba license](https://github.com/samba-team/samba/blob/master/COPYING).
- The Go toolchain and linked modules use the notices in this directory.
  Module versions are recorded in [go.mod](../control/go.mod).
