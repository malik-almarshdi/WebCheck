# OWASP Juice Shop: the independent discovery benchmark

Approved by the product owner on 2026-12-31 (03:34 Riyadh) as the independent benchmark for WebCheck's discovery
capabilities. WebCheck was not developed against it. Its first scan, made with the scanner exactly as it was
before any change in this phase, is the independent figure; any later figure is labelled "after tuning".

## Source (recorded before the download)

| Item | Value |
|---|---|
| Project | OWASP Juice Shop, https://owasp.org/www-project-juice-shop/ |
| Official repository | https://github.com/juice-shop/juice-shop (tags read with `git ls-remote`; newest tag `v20.5.0`) |
| Package | Official prebuilt release asset `juice-shop-20.5.0_node22_linux_x64.tgz` |
| URL | https://github.com/juice-shop/juice-shop/releases/download/v20.5.0/juice-shop-20.5.0_node22_linux_x64.tgz |
| Download size | 62,719,966 bytes (59.8 MiB), from the release asset's `Content-Length` |
| Runtime | Node.js 22 (the lab has v22.23.5) |
| SHA-256 (computed after download) | `575002323d9b26d543d713f09998830ff540fe59c041acb66dad631b23f9c210` |

Docker was not used: the lab machine has no Docker daemon.

## Lab conditions

- Unpacked outside the repository in its own directory and run as an unprivileged user, bound to 127.0.0.1 only.
  It is never exposed publicly and no external target is involved.
- Its own seeded, synthetic data only. No real accounts or credentials.
- WebCheck scans it with its normal, non-destructive settings: no data-changing API calls, no load testing and
  no bypassing of anything.
- Juice Shop's code is not changed. Its challenge list (`data/static/challenges.yml`) is the source of the
  ground truth.

## How it runs in the lab

`selftest/juiceshop/run_juiceshop.sh` unpacks the release outside the repository and runs it as the unprivileged
user `jsbench`, with `selftest/juiceshop/loopback-only.js` preloaded so that every server socket binds to
127.0.0.1. Checked on the first start: it listens on 127.0.0.1:3000 only, and the machine's other address refuses
connections.

## Ground truth

`selftest/juiceshop/ground_truth.json` was written and committed before WebCheck first scanned Juice Shop. It
places each of the 118 challenges either in scope (11 weaknesses) or out of scope, with a reason. In scope means
an automated, non-destructive scanner can observe the weakness with GET requests, a signed-in browser and
read-only API calls, without solving a puzzle or chaining exploits. The developer made this selection. The
challenges are also not a complete list of Juice Shop's weaknesses, so findings outside them are classified by
hand in `manual_classification.json`.
