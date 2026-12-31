# Reviewed browser manifest (SEC-06)

**The full procedure is `docs/IMAGE_BUILD.md`** (two independent recording builds compared file by file, checked
against the locked Playwright, a tampered manifest that must fail the build, a second person's review). The notes
below describe how the Dockerfile uses the manifest.

`deploy/Dockerfile.worker` looks here for `browser-manifest.json`:

* **absent** (as committed today): the build **fails**, unless it is an explicit recording build
  (`--build-arg RECORD_BROWSER_MANIFEST=1`), which records the manifest at `/etc/webcheck/browser-manifest.json`
  and marks the image `UNPINNED-BROWSER` (never to be deployed);
* **present**: the build copies it into the image and runs `python -m webcheck browser-manifest verify`; any
  difference in Playwright, its driver or any Chromium file fails the build.

To pin the build: build once, review it, then copy the image's manifest here and commit it:

```sh
docker run --rm --entrypoint cat webcheck-worker:2.0.0a3 /etc/webcheck/browser-manifest.json \
  > deploy/browser/browser-manifest.json
```

Every later build (and every worker, through `WEBCHECK_BROWSER_MANIFEST`) then uses exactly that build. Update it
only together with a reviewed Playwright upgrade in `requirements-worker-lock.txt`.

## Pinning the browser build (SEC-06, independent review FR-07)

The worker image refuses to build without `deploy/browser/browser-manifest.json`. To create it once:

1. `docker build -f deploy/Dockerfile.worker --build-arg RECORD_BROWSER_MANIFEST=1 -t webcheck-worker:record .`
2. `docker run --rm --entrypoint cat webcheck-worker:record /etc/webcheck/browser-manifest.json > deploy/browser/browser-manifest.json`
3. Review it (Playwright version, Chromium revision and build, executable SHA-256s; compare with a second build
   on another machine or with Playwright's published revision), commit it, and rebuild without the argument.
   The recording image carries `/etc/webcheck/UNPINNED-BROWSER` and must not be deployed.

Until a reviewed manifest is committed, SEC-06 is only partly fixed: Python dependencies are hash-locked and
the installed browser is checked against the manifest at run time, but the first download itself is not
pinned to a reviewed hash. The manifest is not committed in this repository because the development
workspace's browser install differs from a clean image build and container registries were unreachable.
