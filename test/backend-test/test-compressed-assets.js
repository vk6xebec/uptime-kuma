const { test } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const { once } = require("node:events");
const fs = require("node:fs");
const path = require("node:path");
const { tmpdir } = require("node:os");
const zlib = require("node:zlib");
const express = require("express");
const compressedAssets = require("../../server/compressed-assets");

test("static assets respect accepted encodings and prefer Zstandard on ties", async (t) => {
    const root = fs.mkdtempSync(path.join(tmpdir(), "kuma-compression-"));
    t.after(() => fs.rmSync(root, { recursive: true, force: true }));
    const file = path.join(root, "app.js");
    const source = Buffer.from("console.log('hello');".repeat(100));
    const { compressAssets } = await import("../../extra/compress-assets.mjs");
    fs.writeFileSync(file, source);
    await compressAssets(root);
    const decode = {
        zstd: zlib.zstdDecompressSync,
        br: zlib.brotliDecompressSync,
        gzip: zlib.gunzipSync,
        identity: (value) => value,
    };
    const app = express();
    app.use(compressedAssets(root));
    app.get("/next", (req, res) => res.send(req.get("Accept-Encoding")));
    const server = app.listen(0, "127.0.0.1");
    t.after(() => server.close());
    await once(server, "listening");

    for (const [accept, expected] of [
        ["gzip, br, zstd", "zstd"],
        ["br, gzip", "br"],
        ["gzip", "gzip"],
        ["br, zstd;q=0.3", "br"],
        ["gzip, zstd;q=0, br;q=0", "gzip"],
        ["zstd;q=0, *;q=1", "br"],
        ["identity", "identity"],
        ["", "identity"],
        ["deflate", "identity"],
    ]) {
        const url = "http://127.0.0.1:" + server.address().port;
        const headers = accept ? { "Accept-Encoding": accept } : {};
        const [res] = await once(http.get(url + "/app.js", { headers }), "response");
        const chunks = [];
        for await (const chunk of res) {
            chunks.push(chunk);
        }
        assert.equal(res.statusCode, 200);
        assert.equal(res.headers["content-encoding"] || "identity", expected, accept);
        assert.equal(res.headers.vary, "Accept-Encoding");
        assert.deepEqual(decode[expected](Buffer.concat(chunks)), source);
    }

    const header = "gzip, br, zstd";
    const response = await fetch("http://127.0.0.1:" + server.address().port + "/next", {
        headers: { "Accept-Encoding": header },
    });
    assert.equal(await response.text(), header);
});
