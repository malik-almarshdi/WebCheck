#!/bin/sh
# Unpack the official OWASP Juice Shop release (docs/JUICE_SHOP.md) outside the repository and run it as the
# unprivileged user "jsbench", bound to 127.0.0.1 only. Usage: run_juiceshop.sh RELEASE.tgz DIR [PORT]
set -eu
TGZ=$1; DIR=$2; PORT=${3:-3000}
EXPECTED=575002323d9b26d543d713f09998830ff540fe59c041acb66dad631b23f9c210
echo "$EXPECTED  $TGZ" | sha256sum -c - >/dev/null || { echo "release hash does not match docs/JUICE_SHOP.md" >&2; exit 2; }
HERE=$(cd "$(dirname "$0")" && pwd)
id jsbench >/dev/null 2>&1 || useradd -r -M -s /usr/sbin/nologin jsbench
mkdir -p "$DIR" && tar -xzf "$TGZ" -C "$DIR"
APP="$DIR/juice-shop_20.5.0"
cp "$HERE/loopback-only.js" "$DIR/loopback-only.js"; chmod 644 "$DIR/loopback-only.js"
chown -R jsbench "$APP"
su jsbench -s /bin/sh -c "cd '$APP' && PORT=$PORT NODE_ENV=production exec node --require '$DIR/loopback-only.js' build/app.js" &
for i in $(seq 1 60); do
  curl -s --noproxy 127.0.0.1 -o /dev/null "http://127.0.0.1:$PORT/" && break; sleep 1
done
grep -qi "$(printf '%04X' "$PORT")" /proc/net/tcp && awk 'NR>1 && $4=="0A"' /proc/net/tcp | grep -i ":$(printf '%04X' "$PORT") " | grep -qv "^ *[0-9]*: 0100007F" \
  && { echo "Juice Shop is listening on a non-loopback address; stopping" >&2; kill %1; exit 3; }
echo "Juice Shop on http://127.0.0.1:$PORT/ (loopback only)"
wait
