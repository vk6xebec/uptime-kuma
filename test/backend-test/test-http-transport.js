const { test } = require("node:test");
const assert = require("node:assert/strict");
const http = require("node:http");
const zlib = require("node:zlib");
const { once } = require("node:events");
const Monitor = require("../../server/model/monitor");
const { probe } = require("../../server/monitor-types/http3");

test("HTTP monitors decode compressed responses before matching and saving", async (t) => {
    const json = '{"value":"available"}';
    const responses = {
        gzip: zlib.gzipSync(json),
        deflate: zlib.deflateSync(json),
        br: zlib.brotliCompressSync(json),
        zstd: zlib.zstdCompressSync(json),
        identity: json,
        broken: Buffer.from("incomplete"),
        large: zlib.zstdCompressSync(Buffer.alloc(17 * 1024 * 1024)),
    };
    const server = http.createServer((req, res) => {
        const name = req.url.slice(1);
        res.setHeader("X-Accepted", req.headers["accept-encoding"]);
        res.setHeader("Content-Encoding", ["broken", "large", "error"].includes(name) ? "zstd" : name);
        res.statusCode = name === "error" ? 503 : 200;
        res.end(responses[name] || responses.zstd);
    });
    server.listen(0, "127.0.0.1");
    await once(server, "listening");
    t.after(() => server.close());
    const monitor = Object.create(Monitor.prototype);
    const get = (name, headers = {}) =>
        monitor.makeAxiosRequest({
            url: "http://127.0.0.1:" + server.address().port + "/" + name,
            proxy: false,
            headers,
        });
    for (const name of ["zstd", "br", "gzip", "deflate", "identity"]) {
        const response = await get(name);
        assert.deepEqual(response.data, { value: "available" });
        assert.match(response.headers["x-accepted"], /^zstd/);
    }
    assert.equal((await get("br", { "accept-encoding": "br" })).headers["x-accepted"], "br");
    await assert.rejects(get("error"), (error) => error.response?.data?.value === "available");
    await assert.rejects(get("broken"));
    const { request } = require("../../server/http-response");
    const response = await request({}, async (options) => {
        assert.equal(options.decompress, false);
        return { data: responses.br, headers: { "content-encoding": "br" } };
    });
    assert.deepEqual(response.data, { value: "available" });
    await assert.rejects(get("large"), { code: "ERR_BUFFER_TOO_LARGE" });
    await assert.rejects(get("unknown"), /Unsupported HTTP content encoding/);
});

test("HTTP/3 monitor rejects unsafe or unsupported targets before spawning curl", async () => {
    for (const url of ["http://example.org", "file:///etc/hosts", "https://foo:bar@example.org/"]) {
        await assert.rejects(probe({ url }), /direct HTTPS/);
    }
    await assert.rejects(probe({ url: "https://example.org/", proxy_id: 1 }), /direct HTTPS/);
});
