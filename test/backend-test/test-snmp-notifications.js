import { test } from "node:test";
import assert from "node:assert/strict";
import { forward, parseNotification } from "../../extra/snmp-notifications/forward";
import { notificationRule, matchNotification } from "../../server/snmp-notification";

const header = "3|3|switch|TCP: [127.0.0.1]:162|TRAP2, SNMP v3, user switch, context ";
const uptime = ".1.3.6.1.2.1.1.3.0 0:0:00:01.23";
const binding = ".1.3.6.1.6.3.1.1.4.1.0 .1.3.6.1.6.3.1.1.5.3";
const input = [header, uptime, binding].join("\n");
const policy = {
    snmpSecurityName: "switch",
    snmpNotificationTransport: "tcp",
    snmpDownOid: "1.3.6.1.6.3.1.1.5.3",
    snmpUpOid: "1.3.6.1.6.3.1.1.5.4",
};

test("SNMPv3 drops arbitrary payloads and rejects malformed notifications", () => {
    const event = parseNotification(input + "\n" + binding.replace("5.3", "5.4"));
    assert.deepEqual(event, { kind: "TRAP", transport: "tcp", name: "switch", oid: policy.snmpDownOid });
    for (const invalid of [
        input.replace("3|3", "2|3"),
        input.replace("3|3", "3|4"),
        input.replace("TCP", "TLSTCP"),
        input.replace("switch|", "other|"),
        input.replace("context ", "context other"),
        input.replace("TRAP2", "GET"),
        input.replace(uptime, "unexpected"),
        input.replace(binding, "arbitrary\n" + binding),
        input.replace(binding, binding + " trailing"),
    ]) {
        assert.throws(() => parseNotification(invalid));
    }
});

test("SNMP policies reject ambiguous or unexpected state transitions", () => {
    const event = parseNotification(input);
    assert.throws(() => notificationRule({ ...policy, snmpDownOid: policy.snmpUpOid }));
    assert.throws(() => notificationRule({ ...policy, snmpUpOid: "linkUp" }));
    assert.throws(() => matchNotification(policy, { ...event, oid: "1.2.3" }));
    assert.throws(() => matchNotification(policy, { ...event, kind: "GET" }));
    assert.throws(() => matchNotification(policy, { ...event, msg: "pretend" }));
});

test("SNMP relay refuses insecure or ambiguous URLs before dispatch", async () => {
    for (const url of [
        "http://example.invalid/api/push/test",
        "https://example.invalid/api/push/test?status=down",
        "https://user@example.invalid/api/push/test",
        "http://127.0.0.1/other",
    ]) {
        await assert.rejects(forward(url, {}), /protected push URL/);
    }
});
