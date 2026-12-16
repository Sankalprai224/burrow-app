# Contributing to Burrow

Thanks for helping. Bug reports, fixes and documentation improvements are all welcome.

## Before you start
- Open an issue first for anything bigger than a small fix, so we can agree on the approach.
- Security problems go through [SECURITY.md](SECURITY.md), not public issues.

## Setup
You need Go 1.23 or later.

```sh
go build -o burrow ./cmd/burrow
go vet ./...
go test ./...
```

Platform code lives in `cmd/burrow/platform_{linux,windows}.go`. If you change one, make sure the others still build:

```sh
for t in linux/amd64 windows/amd64; do GOOS=${t%/*} GOARCH=${t#*/} go build -o /dev/null ./cmd/burrow; done
```

## Pull requests
- Keep each PR to one change, with a short description of what and why.
- Run `gofmt -l .` and `go vet ./...`; CI checks both.
- Add a test when you fix a bug or add behaviour.
- Never commit servers, keys, tokens or personal paths. Server addresses come from `release.env` (ignored by git).

## Commit messages
Use a short imperative summary, with a prefix when it helps: `feat(vpn): ...`, `fix(gui): ...`, `docs: ...`.
