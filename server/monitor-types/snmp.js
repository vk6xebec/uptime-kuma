const { MonitorType } = require("./monitor-type");
const { UP } = require("../../src/util");
const { evaluateJsonQuery } = require("../jsonata-sandbox");
const { getSnmpOptions } = require("../snmp-options");
const { getStreamValue } = require("../snmp-stream");
const snmp = require("net-snmp");

class SNMPMonitorType extends MonitorType {
    name = "snmp";

    /**
     * @inheritdoc
     */
    async check(monitor, heartbeat, _server) {
        const options = getSnmpOptions(monitor);
        const value =
            options.transport === "udp"
                ? await this.getDatagramValue(monitor, options.user)
                : await getStreamValue(monitor, options);
        const { status, response } = await evaluateJsonQuery(
            value,
            monitor.jsonPath,
            monitor.jsonPathOperator,
            monitor.expectedValue
        );
        if (!status) {
            throw new Error(
                `JSON query does not pass (comparing ${response} ${monitor.jsonPathOperator} ${monitor.expectedValue})`
            );
        }
        heartbeat.status = UP;
        heartbeat.msg = `JSON query passes (comparing ${response} ${monitor.jsonPathOperator} ${monitor.expectedValue})`;
    }

    /**
     * @param {object} monitor Monitor configuration
     * @param {object} user USM user for SNMPv3
     * @returns {Promise<unknown>} First varbind value
     */
    async getDatagramValue(monitor, user) {
        const options = {
            port: monitor.port || "161",
            retries: monitor.maxretries,
            timeout: monitor.timeout * 1000,
            version: snmp.Version[monitor.snmpVersion],
        };
        const session = user
            ? snmp.createV3Session(monitor.hostname, user, options)
            : snmp.createSession(monitor.hostname, monitor.radiusPassword, options);
        try {
            const varbinds = await new Promise((resolve, reject) => {
                session.on("error", reject);
                session.get([monitor.snmpOid], (error, results) => {
                    error ? reject(error) : resolve(results);
                });
            });
            if (!varbinds?.length) {
                throw new Error(`No varbinds returned from SNMP session (OID: ${monitor.snmpOid})`);
            }
            if (snmp.isVarbindError(varbinds[0])) {
                throw new Error(snmp.varbindError(varbinds[0]));
            }
            return varbinds[0].value;
        } finally {
            session.close();
        }
    }
}

module.exports = {
    SNMPMonitorType,
};
