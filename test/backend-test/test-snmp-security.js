const { test } = require("node:test");
const assert = require("node:assert/strict");
const snmp = require("net-snmp");
const { EventEmitter } = require("node:events");
const { getSnmpOptions } = require("../../server/snmp-options");
const { SNMPMonitorType } = require("../../server/monitor-types/snmp");
const { monitorConfigSchema } = require("../../server/types");
const { UP } = require("../../src/util");

const credentials = { snmpAuthPassphrase: "fixture auth", snmpPrivPassphrase: "fixture priv" };
const monitor = {
    snmpVersion: "3",
    snmp_v3_username: "fixture",
    hostname: "127.0.0.1",
    snmpOid: "1.3.6.1.2.1.1.6.0",
    port: 161,
    timeout: 1,
    maxretries: 0,
    jsonPath: "$",
    jsonPathOperator: "==",
    expectedValue: "42",
};

for (const auth of ["sha256", "sha512", "sha", "sha1", "md5"]) {
    for (const level of ["authNoPriv", "authPriv"]) {
        test(`USM ${auth} ${level} uses the selected protocol and closes the session`, async (t) => {
            const session = new EventEmitter();
            session.get = (oids, done) => done(null, [{ type: snmp.ObjectType.Integer, value: 42 }]);
            session.close = t.mock.fn();
            const create = t.mock.method(snmp, "createV3Session", () => session);
            const getConfig = () => ({
                ...credentials,
                snmpSecurityLevel: level,
                snmpAuthProtocol: auth,
                snmpPrivProtocol: "aes256b",
            });
            const heartbeat = {};
            await new SNMPMonitorType().check({ ...monitor, getConfig }, heartbeat);
            const [, user] = create.mock.calls[0].arguments;
            assert.equal(user.level, snmp.SecurityLevel[level]);
            assert.equal(user.authProtocol, snmp.AuthProtocols[auth === "sha1" ? "sha" : auth]);
            assert.equal(user.authKey, credentials.snmpAuthPassphrase);
            assert.equal(user.privKey, level === "authPriv" ? credentials.snmpPrivPassphrase : undefined);
            assert.equal(user.privProtocol, level === "authPriv" ? snmp.PrivProtocols.aes256b : undefined);
            assert.equal(heartbeat.status, UP);
            assert.equal(session.close.mock.callCount(), 1);
        });
    }
}

test("USM aliases preserve the selected label and use the same wire protocols", () => {
    for (const snmpTransport of ["udp", "tcp"]) {
        for (const snmpAuthProtocol of ["sha", "sha1", "md5"]) {
            for (const snmpPrivProtocol of ["aes", "aes128"]) {
                const config = {
                    ...credentials,
                    snmpSecurityLevel: "authPriv",
                    snmpTransport,
                    snmpAuthProtocol,
                    snmpPrivProtocol,
                };
                const saved = monitorConfigSchema.parse(config);
                assert.deepEqual(saved, config);
                const { user } = getSnmpOptions({ ...monitor, getConfig: () => saved });
                assert.equal(
                    user.authProtocol,
                    snmpAuthProtocol === "md5" ? snmp.AuthProtocols.md5 : snmp.AuthProtocols.sha
                );
                assert.equal(user.privProtocol, snmp.PrivProtocols.aes);
            }
        }
    }
});

test("authentication and privacy accept 255 characters and reject longer passphrases", () => {
    const config = {
        snmpSecurityLevel: "authPriv",
        snmpAuthProtocol: "sha512",
        snmpPrivProtocol: "aes256b",
        snmpAuthPassphrase: "a".repeat(255),
        snmpPrivPassphrase: "b".repeat(255),
    };
    for (const snmpTransport of ["udp", "tcp"]) {
        const options = (values) => getSnmpOptions({ ...monitor, getConfig: () => ({ ...values, snmpTransport }) });
        assert.ok(monitorConfigSchema.safeParse(config).success);
        assert.equal(options(config).user.authKey, config.snmpAuthPassphrase);
        assert.equal(options(config).user.privKey, config.snmpPrivPassphrase);
        for (const key of ["snmpAuthPassphrase", "snmpPrivPassphrase"]) {
            const oversized = { ...config, [key]: config[key] + "x" };
            assert.equal(monitorConfigSchema.safeParse(oversized).success, false);
            assert.throws(() => options(oversized), /8 to 255/);
        }
    }
});

test("invalid settings fail before network I/O", () => {
    const config = { snmpSecurityLevel: "authPriv", snmpAuthProtocol: "sha512", snmpPrivProtocol: "aes256b" };

    for (const change of [
        { snmpTransport: "auto" },
        { snmpSecurityLevel: "auto" },
        { snmpAuthProtocol: "unknown" },
        { snmpPrivProtocol: "aes256r" },
    ]) {
        assert.throws(() => getSnmpOptions({ ...monitor, getConfig: () => ({ ...config, ...change }) }));
        assert.equal(monitorConfigSchema.safeParse(change).success, false);
    }
    const getConfig = () => ({ ...credentials, ...config, snmpTransport: "tcp" });
    for (const change of [
        { snmp_v3_username: "" },
        { snmpAuthPassphrase: "short" },
        { snmpPrivPassphrase: null },
        { snmpAuthPassphrase: "password\nINJECT" },
        { hostname: "udp:localhost" },
        { snmpOid: "-V" },
        { port: 70000 },
    ]) {
        assert.throws(
            () => getSnmpOptions({ ...monitor, ...change, getConfig: () => ({ ...getConfig(), ...change }) }),
            /SNMP/
        );
    }
    assert.throws(() => getSnmpOptions({ ...monitor, getConfig: () => ({ snmpTransport: "tls" }) }), /certificate/);
});

test("a session error rejects the poll without throwing from the event callback", async (t) => {
    const session = new EventEmitter();
    session.get = () => queueMicrotask(() => session.emit("error", new Error("poll failed")));
    session.close = t.mock.fn();
    t.mock.method(snmp, "createV3Session", () => session);
    await assert.rejects(new SNMPMonitorType().check(monitor, {}), /poll failed/);
    assert.equal(session.close.mock.callCount(), 1);
});

test("switching away from USM privacy clears unused secrets", () => {
    const Monitor = require("../../server/model/monitor");
    const bean = Object.assign(Object.create(Monitor.prototype), {
        ...monitor,
        type: "snmp",
        interval: 60,
        retryInterval: 60,
        radiusPassword: "old community",
    });
    bean.applyClientConfig({ ...credentials, snmpSecurityLevel: "authNoPriv", snmpAuthProtocol: "sha256" });
    bean.validate();
    Object.assign(bean, {
        kafkaProducerBrokers: null,
        kafkaProducerSaslOptions: null,
        rabbitmqNodes: null,
        conditions: null,
        accepted_statuscodes_json: "[]",
    });
    const preload = Object.fromEntries(
        ["paths", "childrenIDs", "activeStatus", "forceInactive", "notifications", "tags", "maintenanceStatus"].map(
            (key) => [key, new Map()]
        )
    );
    const publicData = bean.toJSON(preload, false);
    assert.ok(!("snmpAuthPassphrase" in publicData.config));
    assert.ok(!("snmpPrivPassphrase" in publicData.config));
    assert.equal(bean.toJSON(preload, true).config.snmpAuthPassphrase, credentials.snmpAuthPassphrase);
    assert.equal(bean.radiusPassword, null);
    assert.equal(bean.getConfig().snmpPrivPassphrase, undefined);
    assert.equal(bean.getConfig().snmpAuthPassphrase, credentials.snmpAuthPassphrase);
    bean.applyClientConfig({ snmpSecurityLevel: "noAuthNoPriv" });
    bean.validate();
    assert.equal(bean.getConfig().snmpAuthPassphrase, undefined);
});
