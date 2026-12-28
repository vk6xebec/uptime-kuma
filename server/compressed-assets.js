const expressStaticGzip = require("express-static-gzip");
const Negotiator = require("negotiator");

const encodings = ["zstd", "br", "gzip", "identity"];

/**
 * Prefer Zstandard only when client quality values tie.
 * @param {string} root Directory of precompressed assets
 * @returns {import("express").RequestHandler} Static file middleware
 */
module.exports = function compressedAssets(root) {
    const serve = expressStaticGzip(root, {
        enableBrotli: true,
        customCompressions: [{ encodingName: "zstd", fileExtension: "zst" }],
    });
    return (req, res, next) => {
        const original = req.headers["accept-encoding"];
        if (!original) {
            return serve(req, res, next);
        }
        req.headers["accept-encoding"] = new Negotiator(req).encodings(encodings, encodings).join(", ");
        return serve(req, res, (error) => {
            req.headers["accept-encoding"] = original;
            next(error);
        });
    };
};
