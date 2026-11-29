## What and why

## Security self-review

- [ ] Input validated at the boundary (sizes, UTF-8, ranges)?
- [ ] Limits set for every new buffer/collection/queue?
- [ ] No new `unwrap`/`expect`/indexing that can panic on untrusted input?
- [ ] No secrets, passwords or tokens in logs or error messages?
- [ ] Failure paths tested (malformed, oversized, hostile input)?
- [ ] New dependencies justified and `cargo deny check` passes?

## Definition of done

- [ ] Tests added (regression test for fixes), CI green
- [ ] Docs/ADR updated if design changed
