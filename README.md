# Let's Encrypt

[![Build Status][build-img]][build] [![Go Reference][godoc-img]][godoc]

[build]: https://github.com/StalkR/letsencrypt/actions/workflows/build.yml
[build-img]: https://github.com/StalkR/letsencrypt/actions/workflows/build.yml/badge.svg
[godoc]: https://pkg.go.dev/github.com/StalkR/letsencrypt
[godoc-img]: https://pkg.go.dev/badge/github.com/StalkR/letsencrypt.svg

A simple, minimalistic (only `golang.org/x/crypto`, no third-party dependencies)
& reviewable Let's Encrypt tool in Go.

Given:

- a list of domains
- a directory where to put the http-01 acme challenges for those domains
- a directory where to save the certificates (as bundles) and keys

It handles creation or update before certs expire.

Call it with cron regularly (e.g. daily), reload your daemons regularly to pick
up new certs, and you are all set.

An account key is stored as `account.key` in the certificates directory
(created automatically if it doesn't exist).

## Cryptography

Both the TLS key and account key are created using P-384.

## Debian package

For convenience you can install the Debian package:

```
git clone https://github.com/StalkR/letsencrypt
cd letsencrypt
fakeroot debian/rules clean binary
sudo dpkg -i letsencrypt_*.deb
```

- configure domains in `/etc/letsencrypt/domains` (one per line)
- ACME challenges are written in `/var/lib/letsencrypt/acme`
  - configure your `/.well-known/acme-challenge` to point to it
- certs and keys are written in `/var/lib/letsencrypt/certs`
  - configure your daemons to load certs from there
- it runs daily at midnight with 1h jitter via `letsencrypt.timer` on systemd (or `/etc/cron.d/letsencrypt` on non-systemd/sysvinit systems)
  - configure your daemons to reload regularly to pick up new certs automatically
- it renews certs when at most 1/3 of their lifetime remains (e.g. 30 days for 90-day certs)
- logs available via `journalctl -u letsencrypt` on systemd, or `/var/log/letsencrypt/letsencrypt.log` (rotated monthly into `.log.1`) with cron

### Cross-compilation

Because Go supports cross-compilation easily, you can make debs for other
architectures, e.g. `arm64`:

```
dpkg-architecture -a arm64 -c fakeroot debian/rules clean binary
```

## Manual run

```
git clone https://github.com/StalkR/letsencrypt
cd letsencrypt
go build .
./letsencrypt -acme_dir /var/lib/letsencrypt/acme -cert_dir /var/lib/letsencrypt/certs -domains example.com
```

## License

[Apache License, version 2.0](http://www.apache.org/licenses/LICENSE-2.0).

## Bugs, feature requests, questions

Create a [new issue](https://github.com/StalkR/letsencrypt/issues/new).
