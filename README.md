# countersign

An async Rust service that sits in front of a mail store and a mail relay,
adding DKIM signatures and ARC seals to email.

## What it does

Email authentication relies on cryptographic signatures that travel with the
message. This service adds and verifies those signatures at two points in
the mail flow:

### Inbound mode — validate and ARC-seal

```
Internet MTA  ──LMTP──▶  countersign  ──LMTP──▶  mailstore / next hop
                                │
                                ├─ verify all DKIM-Signature headers (RFC 6376)
                                ├─ validate existing ARC chain (RFC 8617)
                                ├─ check SPF for the original client (RFC 7208)
                                ├─ collect the MTA's own results, such as DMARC
                                ├─ add Authentication-Results header (RFC 8601)
                                └─ ARC-seal: prepend AAR + AMS + AS headers
```

Mail arriving from the Internet may have been handled by mailing list servers
or forwarding services that broke the original DKIM signatures.
ARC ([RFC 8617]) lets each intermediary sign a record of the authentication
state it observed, so that your mailstore can still reason about the original
sender's reputation.

SPF needs the address of the client that sent the message to the MTA. Postfix
provides it with its [XFORWARD] command. If the address is missing, SPF isn't
checked.

DMARC isn't checked either. If the MTA does so, it should record the result in
an `Authentication-Results` header. Its results are copied to the header that
this service adds, which replaces the MTA's.

### Outbound mode — DKIM-sign

```
MUA / submission  ──LMTP──▶  countersign  ──LMTP──▶  Internet relay
                                     │
                                     └─ DKIM-sign per sending domain (RFC 6376)
```

Mail submitted by users is signed with the domain's DKIM private key before
it reaches the relay. The signing domain is derived from the `From:` header.

## Architecture

The workspace is split into focused crates with minimal cross-dependencies:

```
crates/
├── email-primitives/   Core types: addresses, headers, messages (RFC 5321/5322)
├── lmtp/               Async LMTP and SMTP server (RFC 2033, RFC 5321)
├── dkim/               DKIM signing and verification (RFC 6376, RFC 8463)
├── arc/                ARC chain validation and sealing (RFC 8617)
├── spf/                SPF evaluation (RFC 7208)
└── service/            Binary: wires the above into inbound/outbound pipelines
```

### Dependency graph

```
service
  ├── arc
  │    ├── dkim
  │    │    └── email-primitives
  │    └── email-primitives
  ├── dkim
  ├── spf
  ├── lmtp
  │    └── email-primitives
  └── email-primitives
```

## Configuration

Configuration is provided as a TOML file, passed via `--config` or the
`COUNTERSIGN_CONFIG` environment variable.

### Inbound example

```toml
mode = "inbound"

[listen]
socket = "/run/countersign/inbound.sock"

[downstream]
socket = "/run/dovecot/lmtp"

[arc]
domain      = "example.com"
selector    = "arc2024"
key_file    = "/etc/countersign/arc.pem"
authserv_id = "mx.example.com"
```

For SPF, Postfix has to be told to pass on the client's address. Do so in
`main.cf`, or with `-o` for the transport that delivers to this service:

```
lmtp_send_xforward_command = yes
```

Whatever can connect to this service can claim to be passing on any address, so
only the MTA should be able to.

The MTA's results are used only if they have the same `authserv_id`. If it goes
by another name, list that in `trusted_authserv_ids`. Either way, the MTA must
delete any header with a trusted name that was there when the message arrived,
or anyone could forge one. OpenDKIM does so with `RemoveARAll yes`.

Failed checks are recorded, but never stop a message from being delivered. It's
for the next hop to decide what to do about them.

If the next hop is amavisd, give it a name of its own by setting
`$myauthservid`. The default is its hostname, and it deletes any
`Authentication-Results` header with the same name as its own.

DKIM and ARC keys and SPF policies are looked up with the system's DNS configuration. To use
another server, set `dns_server = "127.0.0.1:53"` in the `[server]` section.

### Outbound example

```toml
mode = "outbound"

[listen]
socket = "/run/countersign/outbound.sock"

[downstream]
host = "relay.example.com"
port = 25

[[dkim]]
domain   = "example.com"
selector = "dkim2024"
key_file = "/etc/countersign/dkim.pem"
```

A TCP downstream is taken to be an SMTP server. Add `protocol = "lmtp"` to the
`[downstream]` section if it speaks LMTP. Unix sockets are always LMTP.

### Filtering for Postfix

Despite its name, the service can also receive mail by SMTP, which lets it take
the place of a Postfix content filter. Postfix sends it mail on one port, and
takes it back on another:

```toml
[listen]
host = "127.0.0.1"
port = 10024
protocol = "smtp"

[downstream]
host = "127.0.0.1"
port = 10025
```

This works both before the queue (`smtpd_proxy_filter`) and after it
(`content_filter`). Postfix's [SMTPD_PROXY_README] and [FILTER_README] describe
the other half of the configuration.

Postfix can say which client each message came from, and the service passes that
on for the second Postfix service to log. For this, set
`smtpd_authorized_xforward_hosts = 127.0.0.0/8` on the second one. A
`content_filter` also needs `smtp_send_xforward_command = yes` on its transport.

Requests for delivery notifications and internationalised addresses are passed
on too. If the downstream doesn't support `DSN`, set
`smtp_discard_ehlo_keywords = dsn` for the Postfix service that sends to this
one. Otherwise, senders who ask to be told of a successful delivery won't be.

SMTP has one reply for the whole message, so if any recipient is refused then
nobody gets it, and Postfix is given the refusal. If the downstream speaks LMTP
it might refuse someone after others have accepted the message, and they'll get
it again if Postfix retries.

### Key format

Private keys must be PKCS#8 PEM files. Use RSA-2048 for both DKIM and ARC, since
many large providers [can't verify Ed25519 signatures](https://redsift.com/blog/ed25519-dkim-support-weak-keys). Ed25519
keys work too, if you know that whoever receives the mail supports them.

Generate a key:

```sh
openssl genpkey -algorithm RSA -pkeyopt rsa_keygen_bits:2048 -out dkim.pem
```

Get its public key:

```sh
openssl pkey -in dkim.pem -pubout -outform DER | openssl base64 -A
```

Publish that as a DNS TXT record at `<selector>._domainkey.<domain>`. It's too
long for one string, so split it into several of up to 255 characters each:

```
v=DKIM1; k=rsa; p=<base64-encoded-public-key>
```

## Building

```sh
cargo build --workspace
```

## Debian package

Releases are published to an apt repository for Debian 12 and later on amd64:

```sh
sudo install -d /etc/apt/keyrings
sudo curl -fsSLo /etc/apt/keyrings/countersign.asc https://aylett.github.io/countersign/countersign.asc
sudo tee /etc/apt/sources.list.d/countersign.sources <<EOF
Types: deb
URIs: https://aylett.github.io/countersign/
Suites: stable
Components: main
Signed-By: /etc/apt/keyrings/countersign.asc
EOF
sudo apt update
sudo apt install countersign
```

New releases then arrive with `apt upgrade`.

The packaging is in `debian/`. To build a package yourself on Debian, with
[rustup](https://rustup.rs) installed:

```sh
sudo apt install build-essential debhelper python3
dpkg-buildpackage --build=binary --unsigned-changes
sudo apt install ../countersign_*.deb
```

Installing it starts nothing. See [README.Debian](debian/README.Debian) for how
to configure and start the service.

## Running tests

```sh
cargo test --workspace
```

See [AGENTS.md](AGENTS.md) for details on the intended testing strategy.

## Linting and formatting

This project uses [pre-commit] for automated checks. After installing
pre-commit:

```sh
pre-commit install
```

All hooks (Rust formatting, Clippy, YAML formatting, etc.) will run
automatically on `git commit` and `git push`. CI enforces the same checks, and
also lints the workflows with `arbitre`.

## Relevant RFCs

| RFC        | Title                                                                                |
| ---------- | ------------------------------------------------------------------------------------ |
| [RFC 2033] | Local Mail Transfer Protocol                                                         |
| [RFC 5321] | Simple Mail Transfer Protocol                                                        |
| [RFC 5322] | Internet Message Format                                                              |
| [RFC 6376] | DomainKeys Identified Mail (DKIM) Signatures                                         |
| [RFC 7208] | Sender Policy Framework (SPF)                                                        |
| [RFC 8301] | Cryptographic Algorithm and Key Usage Update to DomainKeys Identified Mail           |
| [RFC 8463] | A New Cryptographic Signature Method for DomainKeys Identified Mail (DKIM) — Ed25519 |
| [RFC 8601] | Message Header Field for Indicating Message Authentication Status                    |
| [RFC 8617] | The Authenticated Received Chain (ARC) Protocol                                      |

[filter_readme]: https://www.postfix.org/FILTER_README.html
[pre-commit]: https://pre-commit.com
[rfc 2033]: https://www.rfc-editor.org/rfc/rfc2033
[rfc 5321]: https://www.rfc-editor.org/rfc/rfc5321
[rfc 5322]: https://www.rfc-editor.org/rfc/rfc5322
[rfc 6376]: https://www.rfc-editor.org/rfc/rfc6376
[rfc 7208]: https://www.rfc-editor.org/rfc/rfc7208
[rfc 8301]: https://www.rfc-editor.org/rfc/rfc8301
[rfc 8463]: https://www.rfc-editor.org/rfc/rfc8463
[rfc 8601]: https://www.rfc-editor.org/rfc/rfc8601
[rfc 8617]: https://www.rfc-editor.org/rfc/rfc8617
[smtpd_proxy_readme]: https://www.postfix.org/SMTPD_PROXY_README.html
[xforward]: https://www.postfix.org/XFORWARD_README.html
