// AC-3, SI-10. A trusted snmptrapd authenticates the wire message. Kuma
// independently checks which identity, transport and OIDs may change state.
const { z } = require("zod");

const oid = z
    .string()
    .max(512)
    .regex(/^[0-2](?:\.(?:0|[1-9][0-9]*))+$/);
const identity = z.string().regex(/^[A-Za-z0-9_.@-]{1,32}$/);
const transport = z.enum(["udp", "tcp", "tlstcp", "dtlsudp"]);
const rule = z.object({
    snmpSecurityName: identity,
    snmpTransport: transport,
    snmpDownOid: oid,
    snmpUpOid: oid,
});
const event = z.strictObject({
    name: identity,
    transport,
    kind: z.enum(["TRAP", "INFORM"]),
    oid,
});

/**
 * @param {object} config Monitor configuration
 * @returns {object} A complete, unambiguous pair of state transitions
 * @throws {Error} Missing or overlapping notification rules
 */
function notificationRule(config) {
    const parsed = rule.safeParse(config);
    if (!parsed.success || parsed.data.snmpDownOid === parsed.data.snmpUpOid) {
        throw new Error("SNMPv3 requires a security name, transport and two distinct numeric notification OIDs");
    }
    return parsed.data;
}

/**
 * @param {object} config Stored rules
 * @param {object} body Minimal notification envelope from the local adapter
 * @returns {object} Trusted status and bounded heartbeat message
 * @throws {Error} Invalid or unrelated event
 */
function matchNotification(config, body) {
    const policy = notificationRule(config);
    const result = event.safeParse(body);
    if (result.success) {
        const data = result.data;
        if (
            data.name === policy.snmpSecurityName &&
            data.transport === policy.snmpTransport &&
            [policy.snmpDownOid, policy.snmpUpOid].includes(data.oid)
        ) {
            return {
                status: data.oid === policy.snmpDownOid ? "down" : "up",
                msg: "SNMPv3 " + data.kind + " " + data.transport + " " + data.oid,
            };
        }
    }
    throw new Error("Unexpected SNMP notification");
}

module.exports = { notificationRule, matchNotification };
