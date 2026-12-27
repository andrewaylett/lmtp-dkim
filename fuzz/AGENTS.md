# Fuzz targets

| Target         | Reads                                                 |
| -------------- | ----------------------------------------------------- |
| `address`      | addresses, address lists and `MAIL`/`RCPT` paths      |
| `auth_results` | `Authentication-Results`                              |
| `canonicalize` | messages, through every DKIM canonicalization         |
| `command`      | SMTP and LMTP command lines, `XFORWARD` included      |
| `data`         | what follows `DATA`, however the network splits it    |
| `message`      | messages, which must be written out as they were read |
| `session`      | a client's side of a whole LMTP or SMTP session       |
| `spf`          | SPF policies and their macros                         |
| `tamper`       | edits to a message that we signed and sealed          |
| `tags`         | tag lists: DKIM signatures, ARC seals and key records |
| `verify`       | a stranger's message, verified and sealed             |

The crate is outside the workspace and needs nightly: use the one that
`.github/workflows/fuzz.yml` names.

```sh
cargo +nightly fuzz run --target x86_64-unknown-linux-gnu message \
    fuzz/corpus/message fuzz/seeds/message
```

- `seeds/` is committed and holds every crash found so far, plus examples of
  real input. `corpus/` and `artifacts/` are not committed.
- CI keeps each target's corpus in the Actions cache. Pushes to `main` add to
  it and minimise it, and pull requests start from it. GitHub drops a cache
  that nothing has read for a week, which only loses the head start.
- A crash also gets a regression test in the crate it's about, which fails
  without the fix.
- This repository is public. Don't commit an input that shows an exploitable
  bug before the fix is released.
