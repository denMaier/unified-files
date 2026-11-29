# Contributing

Run these checks from the repository root before submitting changes.

```sh
(cd control && go test -race ./... && go vet ./...)
node --check control/web/app.js
```

For changes to protocol integration, also run the Compose checks in the README.
Use synthetic accounts and sample data in tests. Include the check results in
your pull request.

## Pull requests and releases

PR titles follow [Conventional Commits](https://www.conventionalcommits.org/).
Squash merges use the title as the commit subject.

| Title | Release effect |
| --- | --- |
| `fix: handle an empty config` | Patch |
| `feat: add a new setting` | Minor |
| `feat!: change the config format` | Minor below 1.0, major afterward |
| `ci:`, `docs:`, `test:`, `chore:` | No release on their own |

Release Please opens a version and changelog PR. Merging it tags and publishes
Linux amd64 and arm64 archives with SHA256 checksums. The archives contain the
control binary and license notices. Install Samba and SFTPGo separately.

Dependabot groups weekly patch and minor updates for Go modules and GitHub
Actions. Those PRs merge automatically after required checks pass. Major updates
wait for review. A weekly Go security check proposes patch upgrades when needed.
Release PRs containing only dependency fixes merge automatically after checks.
The first release and releases with project changes wait for maintainer review.
