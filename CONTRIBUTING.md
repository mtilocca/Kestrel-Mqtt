# Contributing

Thanks for helping with Kestrel. The design handbook lives in [docs/](docs/README.md).

## Workflow

- Branch from `main`, open a PR, keep CI green.
- Use [Conventional Commits](https://www.conventionalcommits.org/):
  `feat:`, `fix:`, `sec:`, `docs:`, `test:`, `refactor:`, `perf:`, `chore:`, `ci:`.
- Run `make check` before pushing (fmt, clippy, tests).
- Every bug fix lands with a regression test.
- Record design decisions as a short ADR in `docs/00-decisions.md`.

## Definition of done

- [ ] Code + tests merged, CI green
- [ ] No new `unwrap`/`expect` outside tests
- [ ] Limits considered for any new buffer/collection
- [ ] Docs updated (rustdoc + handbook if design changed)
- [ ] ADR added if a decision was made
- [ ] You can explain the Rust concept the step was meant to teach

## Security

Report vulnerabilities privately; see [SECURITY.md](SECURITY.md).

## License

Contributions are licensed under `Apache-2.0 OR MIT`, at the user's option.
