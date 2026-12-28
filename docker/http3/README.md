# HTTP/3 and transport diagnostics

## Monitor a website

Select **Add New Monitor → HTTP/3** and enter an HTTPS URL. The check sends one direct GET, accepts a 2xx status, discards the body and reports the actual HTTP version. By default [curl attempts QUIC and allows a TCP fallback](https://curl.se/docs/http3.html). Select **Require HTTP/3** to fail if only HTTP/2 or HTTP/1.1 works. A successful fallback is labelled in the heartbeat. Use the ordinary HTTP monitor for custom requests, redirect chains, proxy settings, credentials, body matching and certificate details.

Run `curl -V` inside the Kuma runtime and look for HTTP3 on the Features line. Install a supporting distribution build if absent. Both modes require that capability. The monitor uses curl's CA trust, disables the default curl config, passes the URL via standard input, and caps downloads at 16 MiB and time at 300 seconds. It rejects embedded credentials and configured Kuma proxies. Use an environment with direct egress. A system proxy or blocked UDP may prevent QUIC. Never put secrets in monitor URLs.

The ordinary HTTPS monitor shows the negotiated protocol, cipher, key exchange group and ALPN in its certificate panel when the runtime reports them. A dash means unavailable. For example, X25519MLKEM768 identifies hybrid key exchange. Neither TLS 1.3 alone nor the cipher identifies the group. Certificate signatures are independent. MQTT over TLS, SMTP over TLS, Redis over TLS and secure WebSockets keep the installed TLS provider's negotiation defaults.

The real-browser monitor reports the document's navigation protocol when Chromium supplies a recognized value. The browser can choose a different protocol from the HTTP/3 probe.

## Optional dashboard proxy

The [Compose example](compose.yaml) runs Caddy on an existing Docker network. Set KUMA_NETWORK to its name, KUMA_SITE to the DNS hostname you control and KUMA_UPSTREAM to the backend service and port (default uptime-kuma:3001). Verify that TCP and UDP 443 are available, the hostname resolves to the proxy, certificate issuance is possible and no other proxy owns these ports. Keep the upstream private. Run from this directory after exporting the variables.

```sh
docker compose config --quiet
docker compose up -d
curl --http3-only -fsS -o /dev/null -w '%{http_version}\n' "https://$KUMA_SITE/dashboard"
```

The proxy supports HTTP/1.1, HTTP/2 and HTTP/3. It negotiates [Zstandard or gzip](https://caddyserver.com/docs/caddyfile/directives/encode) for eligible anonymous public status responses, including RSS exports. Requests carrying cookies or Authorization skip this dynamic compression rule. Authenticated dashboard data and Socket.IO traffic stay outside it. Precompressed static assets are handled by Kuma. To stop the proxy, run `docker compose down` and retain the certificate volumes.

## HTTP body compatibility

Ordinary HTTP, Keyword and JSON Query monitors advertise Zstandard, Brotli, gzip and deflate unless the user supplies Accept-Encoding. Both wire and decoded bodies are limited to 16 MiB. Unknown or stacked encodings fail explicitly. Saved responses use Zstandard. The reader accepts existing Brotli history. Back up the database before upgrading because an older application cannot read new Zstandard rows.

## Local verification

With project dependencies installed, build the web UI and run from the repository root.

```sh
node --run build
TEST_BACKEND=1 node --import=tsx --import=./test/setup.ts --test test/backend-test/test-http-transport.js test/backend-test/test-monitor-tls.ts test/backend-test/test-monitor-beat.ts test/backend-test/test-monitor-response.js test/backend-test/test-compressed-assets.js
sh test/http3/interop.sh
```

Run the last test in a disposable Linux network namespace with loopback, Node, OpenSSL, HTTP/3 curl and Caddy. It needs ports 8010, 9011 and 9443. It creates a temporary local CA without installing it into system trust and checks protocol fallback, strict failure, certificate rejection, public RSS compression and cookie exclusion.
