# Contributing

Run these checks from the repository root before submitting changes.

```sh
(cd control && go test -race ./... && go vet ./...)
node --check control/web/app.js
```

For changes to protocol integration, also run the Compose checks in the README.
Use synthetic accounts and sample data in tests. Include the check results in
your pull request.
