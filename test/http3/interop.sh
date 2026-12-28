#!/bin/sh
# Run in a disposable Linux test environment with curl HTTP3, Caddy, OpenSSL and Node dependencies.
set -eu
work=$(mktemp -d)
export KUMA_SITE=localhost:9443 KUMA_UPSTREAM=127.0.0.1:8010
export XDG_DATA_HOME="$work/data" XDG_CONFIG_HOME="$work/config"
cleanup() {
    if [ -n "${proxy:-}" ]; then kill "$proxy" 2>/dev/null || true; fi
    if [ -n "${origin:-}" ]; then kill "$origin" 2>/dev/null || true; fi
    rm -rf -- "$work"
}
trap cleanup EXIT
umask 077
curl -V | grep -q 'Features:.*HTTP3'
openssl req -x509 -newkey rsa:2048 -nodes -days 1 -subj /CN=localhost \
    -addext subjectAltName=DNS:localhost -keyout "$work/key" -out "$work/cert" 2>"$work/openssl.log"
export FIXTURE="$work"
node <<'JS' &
const fs = require("node:fs");
const file = name => fs.readFileSync(process.env.FIXTURE + "/" + name);
function respond(req, res) {
    res.setHeader("Content-Type", "text/plain");
    res.end("Review ".repeat(2048));
}
require("node:http").createServer(respond).listen(8010, "127.0.0.1");
require("node:https").createServer({ key: file("key"), cert: file("cert") }, respond).listen(9011, "127.0.0.1");
JS
origin=$!
sed '1a\    skip_install_trust\n    admin off\n    auto_https disable_redirects' docker/http3/Caddyfile >"$work/Caddyfile"
caddy run --config "$work/Caddyfile" >"$work/caddy.log" 2>&1 &
proxy=$!
root="$XDG_DATA_HOME/caddy/pki/authorities/local/root.crt"
for _ in $(seq 1 40); do
    if [ -s "$root" ] && curl --noproxy '*' --cacert "$root" --http3-only -fs -o /dev/null https://localhost:9443/; then break; fi
    sleep 0.25
done
kill -0 "$origin" "$proxy"
cat "$work/cert" "$root" >"$work/ca"
export CURL_CA_BUNDLE="$work/ca" NO_PROXY=localhost no_proxy=localhost
curl --http3-only -fsS -H 'Accept-Encoding: zstd, gzip' -D "$work/headers" -o /dev/null https://localhost:9443/status/test/rss
grep -qi 'content-encoding: zstd' "$work/headers"
curl --http3-only -fsS -H 'Cookie: session=test' -H 'Accept-Encoding: zstd' -D "$work/headers" -o /dev/null https://localhost:9443/status/test/rss
if grep -qi 'content-encoding:' "$work/headers"; then exit 1; fi
TEST_BACKEND=1 node --import=tsx --import=./test/setup.ts <<'JS'
const { probe } = require("./server/monitor-types/http3");
const assert = require("node:assert/strict");
const run = (port, strict) => probe({ url: "https://localhost:" + port + "/", timeout: 4, getConfigValue: () => strict });
(async () => {
    assert.equal(await run(9443, true), "200 HTTP/3");
    assert.equal(await run(9443, false), "200 HTTP/3");
    assert.equal(await run(9011, false), "200 HTTP/1.1 (fallback)");
    await assert.rejects(run(9011, true));
    process.env.CURL_CA_BUNDLE = process.env.FIXTURE + "/cert";
    await assert.rejects(run(9443, true), /curl 60/);
    console.log("HTTP/3, fallback, trust rejection and Zstandard passed");
})().catch(error => { console.error(error); process.exitCode = 1; });
JS
