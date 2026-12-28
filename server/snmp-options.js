const snmp = require("net-snmp");
const { isIP } = require("node:net");
const { X509Certificate, createPrivateKey } = require("node:crypto");

/**
 * Validate credentials both at save time and before each poll.
 * @throws {Error} Invalid USM or TLS configuration
 * @param {object} monitor Saved monitor or incoming bean
 * @returns {object} Transport and, for USM, the user accepted by net-snmp
 */
function getSnmpOptions(monitor) {
    if (monitor.snmpVersion !== "3") {
        return { transport: "udp" };
    }

    const {
        snmpAuthPassphrase,
        snmpPrivPassphrase,
        snmpTransport: transport = "udp",
        snmpSecurityLevel: level = "noAuthNoPriv",
        snmpAuthProtocol: auth,
        snmpPrivProtocol: privacy,
    } = monitor.getConfig?.() ?? {};
    if (!["udp", "tcp", "tls"].includes(transport)) {
        throw new Error("Unsupported SNMP transport");
    }
    if (transport !== "udp") {
        const host = monitor.hostname;
        if (typeof host !== "string" || (!isIP(host) && !/^[a-z0-9][a-z0-9.-]{0,252}$/i.test(host))) {
            throw new Error("Invalid SNMP host");
        }
        const port = Number(monitor.port);
        if (!Number.isInteger(port) || port < 1 || port > 65535 || !/^[0-2](?:\.\d+)+$/.test(monitor.snmpOid)) {
            throw new Error("Invalid SNMP port or numeric OID");
        }
    }
    if (transport === "tls") {
        try {
            const cert = new X509Certificate(monitor.tlsCert);
            const peer = new X509Certificate(monitor.tlsCa);
            const key = createPrivateKey(monitor.tlsKey);
            if (!cert.checkPrivateKey(key) || peer.fingerprint256 === cert.fingerprint256) {
                throw new Error();
            }
        } catch {
            throw new Error("SNMP TLS requires a matching client certificate and key and a separate agent certificate");
        }
        return { transport };
    }

    const name = monitor.snmp_v3_username;
    if (typeof name !== "string" || !name.trim() || Buffer.byteLength(name) > 32 || /[\0\r\n]/.test(name)) {
        throw new Error("SNMPv3 username is required (up to 32 bytes)");
    }
    if (!["noAuthNoPriv", "authNoPriv", "authPriv"].includes(level)) {
        throw new Error("Unsupported SNMPv3 security level");
    }
    const user = { name, level: snmp.SecurityLevel[level] };
    if (level !== "noAuthNoPriv") {
        if (!["sha256", "sha512", "sha", "sha1", "md5"].includes(auth)) {
            throw new Error("Unsupported SNMPv3 authentication protocol");
        }
        user.authProtocol = snmp.AuthProtocols[auth === "sha1" ? "sha" : auth];
        user.authKey = passphrase(snmpAuthPassphrase, "authentication", transport);
    }
    if (level === "authPriv") {
        if (!["aes", "aes128", "aes256b"].includes(privacy)) {
            throw new Error("Select AES-128 or AES-256 (Blumenthal) for SNMPv3 privacy");
        }
        user.privProtocol = snmp.PrivProtocols[privacy === "aes128" ? "aes" : privacy];
        user.privKey = passphrase(snmpPrivPassphrase, "privacy", transport);
    }
    return { transport, user };
}

/**
 * @throws {Error} Unsupported passphrase
 * @param {string} value Passphrase, never included in errors
 * @param {string} purpose USM key role
 * @param {string} transport Transport name
 * @returns {string} Original passphrase without trimming or truncation
 */
function passphrase(value, purpose, transport) {
    if (typeof value !== "string" || value.length < 8 || value.length > 255 || /[\0\r\n]/.test(value)) {
        throw new Error("SNMPv3 " + purpose + " requires a single-line passphrase of 8 to 255 characters");
    }
    // The native client reads one directive per line. Reject ambiguous quoting or continuation.
    if (transport === "tcp" && (value.trim() !== value || /["\\#]/.test(value))) {
        throw new Error("Unsupported SNMP TCP passphrase quoting, whitespace or escape character");
    }
    return value;
}

module.exports = { getSnmpOptions };
