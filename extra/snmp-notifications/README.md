# SNMPv3 traps and INFORMs for Push monitors

A dedicated Net-SNMP `snmptrapd` verifies notifications and replies to INFORMs.
Its local handler sends minimal metadata to an active Push monitor. Kuma uses
the configured identity, transport and notification OID to decide whether to
raise or clear an alarm. The SNMP credentials stay on the collector.

## Set up a monitor

1. Create a Push monitor and select **Receive SNMPv3 traps and INFORMs**.
2. Set the exact USM security name or certificate-mapped security name and the
   expected transport. Use a unique identity per source. Allow only the
   expected sender addresses at the collector firewall.
3. Enter two different numeric OIDs without a leading dot. For example,
   `1.3.6.1.6.3.1.1.5.3` raises a link-down alarm and
   `1.3.6.1.6.3.1.1.5.4` clears it. Both TRAP and INFORM work for either OID.
   Leave the heartbeat option off unless the sender emits periodic health
   notifications. Quiet devices keep their last state. Identical events
   inside the monitor interval are coalesced.
4. Save the monitor. Store its bare push URL in a file readable only by
   the receiver (mode 0600), in a private directory. Use validated HTTPS
   between hosts. Plain HTTP is accepted only on 127.0.0.1 or ::1. Redirects,
   query parameters and embedded credentials are rejected. Rotate the token
   if exposed and exclude push paths from access logs.

Treat the URL as a bearer credential. Any holder can submit matching metadata.
Restrict access to this push route to the relay. Kuma trusts the receiver to
authenticate the wire message. A successful INFORM response proves SNMP
receipt only. Monitor handler failures separately. There is no durable queue.

## Configure the receiver

Use a current Node.js runtime and Net-SNMP with the required transports.
Run under a dedicated account. Install `forward.js` read-only and give the
daemon a private persistent state directory. Start with one endpoint, one
monitor and the default SNMP context per instance. Use `snmptrapd -n -On`
with an explicit listen address and the following configuration. Keep the
literal backslashes in the format string.

```text
format execute %s|%S|%u|%b|%P\n%V\n%v\n
traphandle default /usr/bin/node /opt/kuma/forward.js /etc/kuma/link.url
```

### UDP or TCP with USM

Use `udp:127.0.0.1:10162` or `tcp:127.0.0.1:10162` for local testing.
Add this access rule for a user named switch01.

```text
authUser execute -s usm switch01 priv
```

Provision users through Net-SNMP's protected persistent configuration while
the receiver is stopped. For traps localize the user against each sender's
authoritative engine ID with `createUser -e ENGINEID`. For INFORMs use the
receiver's own persistent engine ID with `createUser` and no `-e`. Configure
matching SHA-256 or SHA-512 authentication and AES-256 privacy at both ends.
Use `--enable-blumenthal-aes` when building Net-SNMP. The AES-256 key
extension must match on both peers. Keep passphrases out of command lines.

### TLS over TCP or DTLS over UDP with TSM

Build Net-SNMP with TSM, TLSTCP and DTLSUDP and an SSL library supporting the
chosen version. Use `tlstcp:127.0.0.1:10162` or `dtlsudp:127.0.0.1:10162`.
Use a dedicated trust store, map each trusted client certificate to a unique
name and require privacy. Example for a pinned client with CN manager and
receiver identity agent follows.

```text
[snmp] localCert agent
[snmp] trustCert manager
[snmptrapd] certSecName 10 manager --cn
authUser execute -s tsm manager priv
```

Prefer TLS 1.3 over TCP and DTLS 1.3 over UDP. Allow version 1.2 on
both transports for older devices. Verify both certificate directions before enabling the
handler. See the isolated `OPENSSL_CONF` profiles in the test script.
Kuma can check the transport
label only. Certificate transport uses negotiated cipher suites. The USM
authentication and privacy choices apply to the UDP and TCP profiles.

**Hybrid key exchange is preferred when available.** Leave the
[OpenSSL group defaults](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/)
in place on compatible Net-SNMP peers. These allow X25519MLKEM768 with
hybrid-capable peers and classical X25519 with older peers, when using
TLS or DTLS 1.3. Both peers and their cryptographic policies
affect the selection. Verify the negotiated group at the receiver. The
cipher suite alone cannot confirm hybrid key exchange.

## Verify

From the checkout root on Linux with dependencies installed, put matching
`snmptrap`, `snmptrapd`, `openssl` and `node` executables on PATH.
Run each case sequentially with loopback port 43166 free.

```bash
set -e
for transport in udp tcp; do
    for bits in 256 512; do
        bash test/snmp-notifications/interop.sh "$transport" "$bits"
    done
done
bash test/snmp-notifications/interop.sh tlstcp cert
bash test/snmp-notifications/interop.sh dtlsudp cert
```

The fixture creates disposable credentials, invokes the real handler and
checks the transitions with the same matcher used in the Push API. It also
requires a successful INFORM response and rejects untrusted senders.
The Push API tests separately verify SQLite history and webhook delivery.
The example maps whole-device events. It does not correlate individual
interfaces by varbind. Use separate identities or filter at the collector
when a device has several independent alarms.

[Net-SNMP receiver configuration](https://www.net-snmp.org/docs/man/snmptrapd.conf.html)
and [SNMP transport security](https://www.rfc-editor.org/rfc/rfc9456.html)
cover receiver authorization and the TLS transport model.
