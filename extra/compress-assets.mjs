import { readdir, readFile, writeFile } from "node:fs/promises";
import { join } from "node:path";
import { promisify } from "node:util";
import { brotliCompress, constants, gzip, zstdCompress } from "node:zlib";

const formats = [
    [".zst", promisify(zstdCompress), { params: { [constants.ZSTD_c_compressionLevel]: 15 } }],
    [".br", promisify(brotliCompress), { params: { [constants.BROTLI_PARAM_MODE]: constants.BROTLI_MODE_TEXT } }],
    [".gz", promisify(gzip), { level: constants.Z_BEST_COMPRESSION }],
];

/**
 * @param {string} directory Vite output directory
 * @returns {Promise<void>}
 */
export async function compressAssets(directory) {
    const files = await readdir(directory, { recursive: true, withFileTypes: true });
    for (const file of files) {
        if (!file.isFile() || !/\.(js|mjs|json|css|html|svg)$/i.test(file.name)) {
            continue;
        }
        const path = join(file.parentPath, file.name);
        const source = await readFile(path);
        if (source.length <= 1024) {
            continue;
        }
        await Promise.all(
            formats.map(async ([suffix, compress, options]) => {
                await writeFile(path + suffix, await compress(source, options));
            })
        );
    }
}
