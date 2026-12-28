// AC-6 / SI-10. This process is a local Net-SNMP traphandle, never a network
// listener. Only invoke it from an authUser execute rule requiring priv.
const { readFile, stat } = require("node:fs/promises");

/**
 * Decode exactly the header and mandatory varbinds produced by the documented
 * numeric execute format. Never search arbitrary payload text for an OID.
 * @param {string} text One notification from snmptrapd
 * @returns {object} Public notification metadata
 * @throws {Error} Unexpected format, model or PDU
 */
function parseNotification(text) {
    const [header, uptime, notification] = text.split(/\r?\n/, 3);
    const match =
        /^3\|([34])\|([a-zA-Z0-9_.@-]{1,32})\|(UDP|TCP|TLSTCP|DTLSUDP)(?:\/IPv6)?: [^|\n]+\|(TRAP2|INFORM), SNMP v3, user \2, context $/.exec(
            header
        );
    const binding = /^\.?1\.3\.6\.1\.6\.3\.1\.1\.4\.1\.0\s+\.?([0-2](?:\.\d+)+)$/.exec(notification);
    if (!match || !binding || !/^\.?1\.3\.6\.1\.2\.1\.1\.3\.0\s+\S+$/.test(uptime)) {
        throw new Error("Invalid SNMPv3 notification format");
    }
    const [, model, name, transport, kind] = match;
    if ((model === "4") !== ["TLSTCP", "DTLSUDP"].includes(transport)) {
        throw new Error("Unexpected SNMP security model");
    }
    return { name, transport: transport.toLowerCase(), kind: kind === "TRAP2" ? "TRAP" : kind, oid: binding[1] };
}

/**
 * @param {string} destination Secret push URL
 * @param {object} event Validated event
 * @returns {Promise<void>}
 * @throws {Error} Unsafe destination or unsuccessful handoff
 */
async function forward(destination, event) {
    const url = new URL(destination);
    const loopback = url.protocol === "http:" && ["127.0.0.1", "[::1]"].includes(url.hostname);
    if (
        (!loopback && url.protocol !== "https:") ||
        url.username ||
        url.password ||
        url.search ||
        url.hash ||
        !/\/api\/push\/[a-zA-Z0-9_-]+$/.test(url.pathname)
    ) {
        throw new Error("Expected a protected push URL");
    }

    const result = await fetch(url, {
        method: "POST",
        redirect: "error",
        headers: { "Content-Type": "application/json", "X-Kuma-SNMP": "1" },
        body: JSON.stringify(event),
        signal: AbortSignal.timeout(2500),
    });
    if (!result.ok || (await result.json()).ok !== true) {
        throw new Error("Push rejected");
    }
}

/**
 * @returns {Promise<void>}
 * @throws {Error} Unsafe credential file or oversized input
 */
async function main() {
    const file = process.argv[2];
    const info = await stat(file);
    if (!info.isFile() || (info.mode & 0o077) !== 0 || info.size > 4096) {
        throw new Error("Expected a private push URL file");
    }
    let text = "";
    process.stdin.setEncoding("utf8");
    for await (const chunk of process.stdin) {
        text += chunk;
        if (text.length > 128 * 1024) {
            throw new Error("Notification too large");
        }
    }
    const event = parseNotification(text);
    await forward((await readFile(file, "utf8")).trim(), event);
}

if (require.main === module) {
    main().catch(() => {
        // Avoid disclosing the URL token, certificate details or received payload.
        console.error("SNMP notification rejected or push unavailable");
        process.exitCode = 1;
    });
}

module.exports = { parseNotification, forward };
