# Reviewed browser manifest (SEC-06)

`deploy/Dockerfile.worker` looks here for `browser-manifest.json`:

* **absent** (as committed today): the build downloads Chromium for Playwright 1.63.0, records its manifest at
  `/etc/webcheck/browser-manifest.json` in the image and prints a note;
* **present**: the build copies it into the image and runs `python -m webcheck browser-manifest verify`; any
  difference in Playwright, its driver or any Chromium file fails the build.

To pin the build: build once, review it, then copy the image's manifest here and commit it:

```sh
docker run --rm --entrypoint cat webcheck-worker:2.0.0a3 /etc/webcheck/browser-manifest.json \
  > deploy/browser/browser-manifest.json
```

Every later build (and every worker, through `WEBCHECK_BROWSER_MANIFEST`) then uses exactly that build. Update it
only together with a reviewed Playwright upgrade in `requirements-worker-lock.txt`.
