import { test } from "node:test";
import assert from "node:assert";
import fs from "node:fs";
import http from "node:http";
import type { AddressInfo } from "node:net";
import express from "express";
import { createRequire } from "node:module";
import dayjs from "dayjs";

// @ts-ignore
import TestDB from "../mock-testdb";
import { UptimeKumaServer } from "../../server/uptime-kuma-server";

const require = createRequire(import.meta.url);
const { R } = require("redbean-node");
const { Prometheus } = require("../../server/prometheus");
const { Notification } = require("../../server/notification");
const { DOWN, UP } = require("../../src/util");

test("Push API", async (t) => {
    const testDb = new TestDB("./data/test-push-api");
    const notificationHits: string[] = [];
    let notificationServer: http.Server;
    let apiServer: http.Server;
    let baseUrl = "";
    let pushToken = "";
    let monitorID = 0;

    t.before(async () => {
        try {
            fs.rmSync("./data/test-push-api", { recursive: true, force: true });
        } catch {
            console.warn("Unable to remove the old test database, reusing it.");
        }

        await testDb.create();
        await Prometheus.init();
        Notification.init();

        notificationServer = http.createServer((request, response) => {
            notificationHits.push(request.url ?? "");
            response.end("ok");
        });
        notificationServer.listen(0, "127.0.0.1");
        await new Promise((resolve) => notificationServer.once("listening", resolve));

        const notificationPort = (notificationServer.address() as AddressInfo).port;

        const monitor = R.dispense("monitor");
        monitor.name = "push-test";
        monitor.type = "push";
        monitor.push_token = `push-test-${Date.now()}`;
        monitor.interval = 60;
        monitor.active = 1;
        monitor.maxretries = 0;
        monitor.resendInterval = 0;
        monitor.upsideDown = false;
        await R.store(monitor);
        pushToken = monitor.push_token;
        monitorID = monitor.id;

        const notification = R.dispense("notification");
        notification.name = "push-test-webhook";
        notification.active = 1;
        notification.config = JSON.stringify({
            type: "webhook",
            webhookURL: `http://127.0.0.1:${notificationPort}/notify`,
            webhookContentType: "json",
        });
        await R.store(notification);

        const link = R.dispense("monitor_notification");
        link.monitor_id = monitor.id;
        link.notification_id = notification.id;
        await R.store(link);

        const downBeat = R.dispense("heartbeat");
        downBeat.monitor_id = monitor.id;
        downBeat.status = DOWN;
        downBeat.time = R.isoDateTimeMillis(dayjs.utc().subtract(1, "minute"));
        downBeat.msg = "down";
        downBeat.ping = 1;
        downBeat.duration = 0;
        downBeat.retries = 0;
        downBeat.downCount = 0;
        downBeat.important = 1;
        await R.store(downBeat);

        const { default: apiRouter } = await import("../../server/routers/api-router");
        const app = express();
        app.set("query parser", UptimeKumaServer.getInstance().app.get("query parser"));
        app.use(express.json());
        app.use(apiRouter);
        apiServer = app.listen(0, "127.0.0.1");
        await new Promise((resolve) => apiServer.once("listening", resolve));
        baseUrl = `http://127.0.0.1:${(apiServer.address() as AddressInfo).port}`;
    });

    t.after(async () => {
        if (apiServer) {
            await new Promise((resolve) => apiServer.close(resolve));
        }
        if (notificationServer) {
            await new Promise((resolve) => notificationServer.close(resolve));
        }
        await testDb.destroy();
    });

    await t.test("a repeated msg keeps the first value, stores it and notifies once", async () => {
        const response = await fetch(`${baseUrl}/api/push/${pushToken}?status=up&msg=FIRST&msg=SECOND&ping=1.8`);
        const body = await response.json();

        assert.strictEqual(response.status, 200);
        assert.strictEqual(body.ok, true);

        const latest = await R.findOne("heartbeat", " id = (select MAX(id) from heartbeat where monitor_id = ?)", [
            monitorID,
        ]);
        assert.strictEqual(latest.status, UP);
        assert.strictEqual(latest.msg, "FIRST");
        assert.strictEqual(notificationHits.length, 1, "the stored heartbeat must notify once");
    });

    await t.test("SNMP notifications map approved OIDs to stored alarms and recoveries", async () => {
        const monitor = await R.load("monitor", monitorID);
        const url = `${baseUrl}/api/push/${pushToken}`;
        const { forward } = require("../../extra/snmp-notifications/forward");
        const alarm = { name: "fixture", kind: "TRAP", transport: "tcp", oid: "1.3.6.1.6.3.1.1.5.3" };
        await assert.rejects(forward(url, alarm));
        monitor.applyClientConfig({
            snmpNotifications: true,
            snmpSecurityName: "fixture",
            snmpNotificationTransport: "tcp",
            snmpDownOid: "1.3.6.1.6.3.1.1.5.3",
            snmpUpOid: "1.3.6.1.6.3.1.1.5.4",
        });
        await R.store(monitor);
        await monitor.start();
        assert.equal(monitor.nextHeartbeatTime, null);
        await monitor.stop();
        const latest = () => R.findOne("heartbeat", " monitor_id = ? ORDER BY id DESC", [monitorID]);
        assert.equal((await fetch(url + "?status=up")).status, 404);
        await assert.rejects(forward(url, { ...alarm, name: "wrong" }));
        await assert.rejects(forward(url, { ...alarm, transport: "udp" }));
        await assert.rejects(forward(url, { ...alarm, status: "up" }));
        assert.equal((await latest()).status, UP);
        await forward(url, alarm);
        const down = await latest();
        assert.equal(down.status, DOWN);
        assert.match(down.msg, /SNMPv3 TRAP/);
        await forward(url, alarm);
        assert.equal((await latest()).id, down.id);
        await forward(url, { ...alarm, kind: "INFORM", oid: "1.3.6.1.6.3.1.1.5.4" });
        assert.equal((await latest()).status, UP);
        assert.equal(notificationHits.length, 3);

        monitor.applyClientConfig({ ...monitor.getConfig(), snmpExpectHeartbeat: true });
        await monitor.start();
        try {
            assert.ok(monitor.nextHeartbeatTime);
        } finally {
            await monitor.stop();
        }
    });
});
