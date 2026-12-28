const { execFile } = require("node:child_process");
const { devNull } = require("node:os");
const { MonitorType } = require("./monitor-type");
const { UP } = require("../../src/util");

/**
 * Keep URLs out of process arguments, logs and curl's default configuration.
 * @param {object} monitor Monitor settings
 * @returns {Promise<string>} Status and negotiated protocol
 */
async function probe(monitor) {
    let url;
    try {
        url = new URL(monitor.url);
    } catch {
        throw new Error("Invalid HTTP/3 URL");
    }
    if (url.protocol !== "https:" || url.username || url.password || monitor.proxy_id) {
        throw new Error("HTTP/3 requires a direct HTTPS URL without embedded credentials");
    }
    url.hash = "";
    const strict = monitor.getConfigValue("http3Strict", false);
    const seconds = Math.min(300, Math.max(1, Number(monitor.timeout) || 30));
    const args = [
        "--disable",
        "--silent",
        "--globoff",
        "--proto",
        "=https",
        strict ? "--http3-only" : "--http3",
        "--max-time",
        String(seconds),
        "--max-filesize",
        "16777216",
        "--output",
        devNull,
        "--write-out",
        "%{response_code} %{http_version}",
        "--config",
        "-",
    ];
    return new Promise((resolve, reject) => {
        const child = execFile(
            "curl",
            args,
            { timeout: seconds * 1000 + 1000, maxBuffer: 4096, windowsHide: true },
            (error, stdout) => {
                if (error) {
                    const missing = ["ENOENT", 2, 4].includes(error.code);
                    reject(
                        new Error(
                            missing
                                ? "Install curl with HTTP/3 support"
                                : "HTTPS probe failed (curl " + (error.code || "timeout") + ")"
                        )
                    );
                    return;
                }
                const result = /^(\d{3}) (3|2|1\.1)$/.exec(stdout);
                if (!result || (strict && result[2] !== "3")) {
                    reject(new Error("Unexpected HTTP protocol"));
                    return;
                }
                const message = result[1] + " HTTP/" + result[2] + (result[2] === "3" ? "" : " (fallback)");
                if (!result[1].startsWith("2")) {
                    reject(new Error(message));
                    return;
                }
                resolve(message);
            }
        );
        child.stdin.on("error", () => reject(new Error("Could not start HTTP/3 probe")));
        child.stdin.end("url = " + JSON.stringify(url.href) + "\n");
    });
}

class Http3MonitorType extends MonitorType {
    name = "http3";

    /**
     * @inheritdoc
     */
    async check(monitor, heartbeat) {
        heartbeat.msg = await probe(monitor);
        heartbeat.status = UP;
    }
}

module.exports = { Http3MonitorType, probe };
