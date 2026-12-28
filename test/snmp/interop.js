const assert = require("node:assert/strict");
const { readFileSync } = require("node:fs");
const { createServer } = require("node:tls");
const { SNMPMonitorType } = require("../../server/monitor-types/snmp");
const { UP } = require("../../src/util");

const config = {};
const monitor = {
    getConfig: () => config,
    hostname: "127.0.0.1",
    port: 43161,
    timeout: 4,
    maxretries: 0,
    snmpOid: "1.3.6.1.2.1.1.6.0",
    jsonPath: "$",
    jsonPathOperator: "==",
    expectedValue: "LocalFixture",
};
const cert = (file) => readFileSync(process.env.TMPDIR + "/tls/" + file, "utf8");

/**
 * @param {string} label Fixture name
 * @param {boolean} allow Expect an authenticated result or an error
 * @returns {Promise<void>}
 */
async function poll(label, allow = true) {
    const beat = {};
    const check = new SNMPMonitorType().check(monitor, beat);
    if (allow) {
        await check;
        assert.equal(beat.status, UP);
    } else {
        await assert.rejects(check);
        assert.notEqual(beat.status, UP);
    }
    console.log("PASS", label);
}

/**
 * Check the actual handshake independently of Net-SNMP agent settings.
 * @param {string} version Only version offered by this TLS peer
 * @returns {Promise<void>}
 */
async function checkVersion(version) {
    let protocol;
    let rejected;
    const peer = createServer(
        {
            cert: monitor.tlsCa,
            key: cert("private/agent.key"),
            ca: monitor.tlsCert,
            requestCert: true,
            rejectUnauthorized: true,
            minVersion: version,
            maxVersion: version,
        },
        (socket) => {
            protocol = socket.getProtocol();
            socket.destroy();
        }
    );
    peer.on("tlsClientError", (error) => {
        rejected = error.code;
    });
    await new Promise((resolve, reject) => peer.once("error", reject).listen(0, "127.0.0.1", resolve));
    try {
        monitor.port = peer.address().port;
        // This peer intentionally sends no SNMP response.
        await assert.rejects(new SNMPMonitorType().check(monitor, {}));
        if (version === "TLSv1.3") {
            assert.equal(protocol, version);
        } else {
            assert.equal(protocol, undefined);
            assert.match(rejected, /UNSUPPORTED_PROTOCOL|PROTOCOL_VERSION/);
        }
        console.log("PASS", version, protocol || rejected);
    } finally {
        peer.close();
    }
}

/**
 * @returns {Promise<void>} Check legacy monitors, USM, then TSM.
 */
async function run() {
    for (const version of ["1", "2c"]) {
        monitor.snmpVersion = version;
        monitor.radiusPassword = "test-community";
        await poll("community " + version);
    }
    monitor.snmpVersion = "3";
    for (const transport of ["udp", "tcp"]) {
        config.snmpTransport = transport;
        config.snmpSecurityLevel = "noAuthNoPriv";
        monitor.snmp_v3_username = "plain";
        await poll(transport + " noAuthNoPriv");
        config.snmpSecurityLevel = "authNoPriv";
        monitor.snmp_v3_username = "auth";
        config.snmpAuthProtocol = "sha256";
        config.snmpAuthPassphrase = "demoAuth256";
        await poll(transport + " authNoPriv");
        config.snmpSecurityLevel = "authPriv";
        config.snmpAuthPassphrase = "fixtureAuth";
        config.snmpPrivPassphrase = "fixturePriv";
        for (const auth of ["sha", "sha1", "md5"]) {
            monitor.snmp_v3_username = auth === "md5" ? "oldMd5" : "oldSha";
            config.snmpAuthProtocol = auth;
            for (const privacy of ["aes", "aes128"]) {
                config.snmpPrivProtocol = privacy;
                await poll(transport + " " + auth + " " + privacy);
            }
        }
        config.snmpPrivProtocol = "aes256b";
        for (const sha of [256, 512]) {
            config.snmpAuthProtocol = "sha" + sha;
            monitor.snmp_v3_username = "test" + sha;
            config.snmpAuthPassphrase = "demoAuth" + sha;
            config.snmpPrivPassphrase = "demoPriv" + sha;
            await poll(transport + " AES-256 SHA-" + sha);
        }
        config.snmpPrivPassphrase = "incorrectDemo";
        await poll(transport + " reject wrong privacy key", false);
        config.snmpPrivPassphrase = "demoPriv512";
        config.snmpAuthPassphrase = "incorrectDemo";
        await poll(transport + " reject wrong authentication key", false);
        monitor.snmp_v3_username = "maxLength";
        config.snmpAuthPassphrase = "a".repeat(255);
        config.snmpPrivPassphrase = "b".repeat(255);
        await poll(transport + " 255-character authentication and privacy passphrases");
    }
    config.snmpTransport = "tls";
    monitor.tlsCa = cert("certs/agent.crt");
    monitor.tlsCert = cert("certs/manager.crt");
    monitor.tlsKey = cert("private/manager.key");
    await checkVersion("TLSv1.3");
    await checkVersion("TLSv1.2");
    monitor.port = 43162;
    await poll("mutual TLS 1.3 GET");
    monitor.tlsCa = cert("certs/untrusted.crt");
    await poll("reject wrong agent certificate", false);
}

run().catch((error) => {
    console.error(error);
    process.exitCode = 1;
});
