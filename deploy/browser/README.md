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

To pin the build, follow `docs/IMAGE_BUILD.md` with `deploy/scripts/build-images.sh` (`record` on two hosts,
`compare` on the host, `adopt`, commit, `build`, `verify`, review). Do not copy a manifest out of a single image by
hand: one build vouching for itself is what independent review FR-07 rejected.

Every later build (and every worker, through `WEBCHECK_BROWSER_MANIFEST`) then uses exactly that build. Update it
only together with a reviewed Playwright upgrade in `requirements-worker-lock.txt` (`docs/IMAGE_BUILD.md`, "Later
builds"). A recording image carries `/etc/webcheck/UNPINNED-BROWSER` and must not be deployed.

Until a reviewed manifest is committed, SEC-06 is only partly fixed: Python dependencies are hash-locked and
the installed browser is checked against the manifest at run time, but the first download itself is not
pinned to a reviewed hash. The manifest is not committed in this repository because the development
workspace's browser install differs from a clean image build, and in that workspace the Claude workspace's proxy rejects the Docker Hub hosts with HTTP 403 (workspace network policy), so no image can
be built there. It is to be recorded on two external build hosts (`docs/IMAGE_BUILD.md`).
