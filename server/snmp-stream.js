const { execFile } = require("node:child_process");
const { X509Certificate, createPrivateKey } = require("node:crypto");
const { mkdtemp, mkdir, rm, writeFile } = require("node:fs/promises");
const { isIPv6 } = require("node:net");
const { tmpdir } = require("node:os");
const { join } = require("node:path");
const { promisify } = require("node:util");
const snmp = require("net-snmp");

const run = promisify(execFile);
const authNames = new Map([
    [snmp.AuthProtocols.sha256, "SHA-256"],
    [snmp.AuthProtocols.sha512, "SHA-512"],
    [snmp.AuthProtocols.sha, "SHA"],
    [snmp.AuthProtocols.md5, "MD5"],
]);

/**
 * Use the native Net-SNMP client for stream framing and certificate-based TSM.
 * The Node net-snmp package has only datagram transports.
 * @param {object} monitor Validated monitor
 * @param {object} options Validated transport and USM user
 * @returns {Promise<string>} Single scalar result
 */
async function getStreamValue(monitor, options) {
    const { transport, user } = options;
    const tls = transport === "tls";
    const ipv6 = isIPv6(monitor.hostname);
    const host = ipv6 ? `[${monitor.hostname}]` : monitor.hostname;
    const domain = tls ? "tlstcp" : ipv6 ? "tcp6" : "tcp";
    if (process.platform === "win32") {
        throw new Error("SNMP stream monitoring requires a POSIX host with private temporary files");
    }
    const seconds = Math.min(Math.max(Number(monitor.timeout) || 5, 1), 3600);
    const args = ["-v3", "-OqvteU", "-r", "0", "-t", String(seconds)];
    // mkdtemp is private on POSIX. Do not expose secrets through argv, env or stderr.
    const dir = await mkdtemp(join(tmpdir(), "kuma-snmp-"));
    try {
        const env = {
            PATH: process.env.PATH,
            HOME: dir,
            SNMPCONFPATH: dir,
            SNMP_PERSISTENT_DIR: dir,
            MIBS: "",
            LC_ALL: "C",
        };
        if (tls) {
            await writeCredentials(dir, monitor);
            env.OPENSSL_CONF = join(dir, "openssl.cnf");
            args.push("-l", "authPriv", "-T", "our_identity=client", "-T", "their_identity=agent");
        } else {
            args.push("-l", snmp.SecurityLevel[user.level], "-u", user.name);
            if (user.authKey) {
                args.push("-a", authNames.get(user.authProtocol));
                let config = `defAuthPassphrase ${user.authKey}\n`;
                if (user.privKey) {
                    args.push("-x", user.privProtocol === snmp.PrivProtocols.aes256b ? "AES-256" : "AES");
                    config += `defPrivPassphrase ${user.privKey}\n`;
                }
                await writeFile(join(dir, "snmp.conf"), config, { mode: 0o600 });
            }
        }

        args.push(`${domain}:${host}:${Number(monitor.port)}`, monitor.snmpOid);
        const { stdout } = await run("snmpget", args, {
            env,
            timeout: seconds * 1000,
            killSignal: "SIGKILL",
            maxBuffer: 128 * 1024,
        });
        const value = stdout.replace(/\r?\n$/, "");
        if (!value || /^(No Such (Object|Instance)|No more variables)/i.test(value)) {
            throw new Error();
        }
        return value.replace(/^"(.*)"$/s, "$1");
    } catch (error) {
        if (error.code === "ENOENT") {
            throw new Error("SNMP stream monitoring requires the Net-SNMP snmpget client");
        }
        throw new Error(
            `SNMPv3 ${domain} GET failed. Check the OID, client capabilities, credentials and agent policy.`
        );
    } finally {
        await rm(dir, { recursive: true, force: true });
    }
}

/**
 * Isolate identities per poll and pin the agent leaf certificate.
 * @param {string} dir Private temporary directory
 * @param {object} monitor TLS material from the sensitive monitor fields
 * @returns {Promise<void>}
 */
async function writeCredentials(dir, monitor) {
    const certs = join(dir, "tls", "certs");
    const keys = join(dir, "tls", "private");
    await mkdir(certs, { recursive: true });
    await mkdir(keys);
    await writeFile(join(certs, "agent.crt"), new X509Certificate(monitor.tlsCa).toString());
    await writeFile(join(certs, "client.crt"), new X509Certificate(monitor.tlsCert).toString());
    await writeFile(
        join(keys, "client.key"),
        createPrivateKey(monitor.tlsKey).export({ type: "pkcs8", format: "pem" }),
        { mode: 0o600 }
    );
    await writeFile(
        join(dir, "openssl.cnf"),
        `openssl_conf = init
[init]
ssl_conf = ssl
[ssl]
system_default = policy
[policy]
MinProtocol = TLSv1.3
MaxProtocol = TLSv1.3
`
    );
}

module.exports = { getStreamValue };
