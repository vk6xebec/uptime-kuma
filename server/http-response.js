const axios = require("axios");
const zlib = require("node:zlib");
const { promisify } = require("node:util");

const limit = 16 * 1024 * 1024;
const decoders = new Map([
    ["gzip", promisify(zlib.gunzip)],
    ["x-gzip", promisify(zlib.gunzip)],
    ["deflate", promisify(zlib.unzip)],
    ["br", promisify(zlib.brotliDecompress)],
    ["zstd", promisify(zlib.zstdDecompress)],
]);

/**
 * Decode before Axios JSON parsing, including saved error responses.
 * @param {object} response Axios response
 * @returns {Promise<object>} Decoded response
 */
async function decode(response) {
    const { headers } = response;
    let data = response.data;
    const encoding = (headers["content-encoding"] || "identity").trim().toLowerCase();
    if (data.length && encoding !== "identity") {
        const decompress = decoders.get(encoding);
        if (!decompress) {
            throw new Error("Unsupported HTTP content encoding");
        }
        data = await decompress(data, { maxOutputLength: limit });
        delete headers["content-encoding"];
        delete headers["content-length"];
    }
    response.data = axios.defaults.transformResponse.reduce(
        (body, transform) => transform.call(axios.defaults, body, headers),
        data.toString("utf8").replace(/^\uFEFF/, "")
    );
    return response;
}

/**
 * Bound both wire and decoded bytes and respect explicit Accept-Encoding preferences.
 * @param {object} options Axios monitor options
 * @param {Function} send Axios or the monitor's NTLM client
 * @returns {Promise<object>} Axios response
 */
async function request(options, send = axios.request) {
    const headers = { ...options.headers };
    if (!Object.keys(headers).some((key) => key.toLowerCase() === "accept-encoding")) {
        headers["Accept-Encoding"] = "zstd, br, gzip, deflate";
    }
    try {
        const response = await send({
            ...options,
            headers,
            maxContentLength: limit,
            responseType: "arraybuffer",
            decompress: false,
            transformResponse: [],
        });
        return await decode(response);
    } catch (error) {
        if (Buffer.isBuffer(error.response?.data)) {
            await decode(error.response);
        }
        throw error;
    }
}

module.exports = { request };
