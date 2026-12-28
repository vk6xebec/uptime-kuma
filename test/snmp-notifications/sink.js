// SA-11. Local integration sink. Accept only the expected synthetic notification pair.
const { createServer } = require("node:http");
const { appendFileSync, writeFileSync } = require("node:fs");
const { matchNotification } = require("../../server/snmp-notification");

const [transport, name] = process.argv.slice(2);
const policy = {
    snmpTransport: transport,
    snmpSecurityName: name,
    snmpDownOid: "1.3.6.1.6.3.1.1.5.3",
    snmpUpOid: "1.3.6.1.6.3.1.1.5.4",
};

const server = createServer(async (req, res) => {
    try {
        if (req.method !== "POST" || req.url !== "/api/push/fixture" || req.headers["x-kuma-snmp"] !== "1") {
            throw new Error("Invalid request");
        }
        let json = "";
        for await (const chunk of req) {
            json += chunk;
        }
        const event = JSON.parse(json);
        const { status } = matchNotification(policy, event);
        appendFileSync("received", event.kind + " " + status + "\n");
        res.end(JSON.stringify({ ok: true }));
    } catch {
        res.writeHead(400).end();
    }
});
server.listen(0, "127.0.0.1", () => {
    writeFileSync("url", `http://127.0.0.1:${server.address().port}/api/push/fixture`, { mode: 0o600 });
});
