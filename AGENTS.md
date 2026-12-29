# AGENTS.md

Guide for coding agents and new contributors. The verifier checks remotely whether an ESPHome device runs the expected firmware. It is one of four parts, see [Remote Attestation for ESPHome](https://github.com/michisec/remote-attestation-for-esphome).

## Where to find what

[docs/development.md](docs/development.md) lists the packages and what must be changed together with other repositories. Where new code belongs:

- One file per task, in the package that already has the topic. The database has one file per table, the API separates checking (`attest.go`), registering (`registry.go`) and the overview (`overview.go`). Values that go over the wire are constants, for example in `policy`.
- `client`, `device` and `esphome` are public and used by the dashboard. Everything else stays in `internal`.
- **Tests:** Go tests are next to the code. In `tests`, shared fixtures go into `conftest.py`, helpers into `goverifier.py`. Test files do not import from each other.

## Checking a change

| Changed | Run |
|---|---|
| Go | `gofmt -l . && go vet ./... && go test ./...` |
| API, token format, `tests` | also `pytest` |

- GitHub Actions runs the same tests and golangci-lint for every pull request and every push to `main`.
- Say which tests did not run.

## Rules

- **Fail closed.** Anything unknown, missing or broken must never count as trusted.
- **Token format:** from the first stable release on, a change needs a new profile, see [docs/eat-profile](docs/eat-profile/README.md). Only run `tests/make_vectors.py` for that, never to make a test pass.
- **Database:** existing installations keep their data. The schema only creates missing tables, there are no migrations.
- **Version:** never change `internal/release/release.go` by hand, the workflow "Create Release" does it.
- **Secrets:** never commit `verifier.env` or keys. `testdata/TEST-ONLY-rsa.pem` is only for tests.

## Style

- Code, comments, documentation and commit messages are in English and in short, plain sentences. Comments explain why, not what.
- Texts for users name the next step, for example "First run: attctl setup".
- Avoid new dependencies and abstractions with only one use.
- Commit messages follow [Conventional Commits](https://www.conventionalcommits.org/en/v1.0.0/), for example `fix(attctl): keep the running firmware allowed`. Types: `feat`, `fix`, `docs`, `test`, `refactor`, `build`, `chore`. The scope is optional and names the package. A change that breaks the API, the token format or existing databases gets a `!` and a `BREAKING CHANGE:` footer.
- The title is short and imperative, the body says why and how it was tested. One topic per commit.
