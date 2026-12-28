# SNMPv3 monitor setup and interoperability

Choose SNMP in the monitor editor. Enter the agent hostname, a numeric OID and the expected JSONata result. Start with `$` for a scalar. Choose version 3. Existing v3 monitors without security settings retain UDP and noAuthNoPriv. Newly selecting v3 starts at authPriv. SNMPv1 and v2c still use the community field.

| Transport | Security model | What to enter |
| --- | --- | --- |
| UDP, usually 161 | USM | Username and level. For authNoPriv choose an authentication protocol and passphrase. Prefer SHA-256 or SHA-512. For authPriv also provide AES-128 or AES-256 Blumenthal and a privacy passphrase. |
| TCP, usually 161 | USM | Same fields. The server also needs a native client. Match the agent's AES key extension method. |
| TLS over TCP, usually 10161 | TSM | Client certificate, unencrypted client private key and pinned agent leaf certificate in PEM format. The agent must map the client certificate to a read-only security name and authorize the OID. Renew the pin when the agent certificate changes. |

For older devices, **SHA** and **SHA1** select the same HMAC-SHA-1-96 protocol. **AES** and **AES-128** select the same AES-128-CFB privacy protocol. Selecting MD5, SHA or SHA1 displays a warning. Prefer SHA-256 or SHA-512 when supported. A failed poll never retries with a weaker algorithm. See [RFC 7860](https://www.rfc-editor.org/rfc/rfc7860.html) and [RFC 3826](https://www.rfc-editor.org/rfc/rfc3826.html).

Blumenthal describes the AES-256 key extension. SHA-256 and SHA-512 are separate authentication choices. TLS uses certificate-based transport security as described in [RFC 6353](https://www.rfc-editor.org/rfc/rfc6353) and [RFC 9456](https://www.rfc-editor.org/rfc/rfc9456). Switching to TLS replaces USM for that monitor. The client prefers mutual TLS 1.3 and accepts TLS 1.2 for compatible older agents. Certificate checks remain mandatory. Plaintext fallback is disabled.

**Hybrid key exchange is preferred when available.** The native client uses the [OpenSSL group defaults](https://docs.openssl.org/3.5/man3/SSL_CTX_set1_curves/). With OpenSSL 3.5 or later and compatible peers, this allows X25519MLKEM768. Devices without hybrid support can negotiate classical key exchange such as X25519 in the same TLS 1.3 handshake. Actual selection depends on both peers and their cryptographic policies. Check the negotiated group to confirm hybrid use.

## Server requirements

UDP uses the existing Node dependency. For TCP and TLS use a POSIX host or custom container with an operator-controlled PATH containing `snmpget`. The stock container may lack this optional client. Confirm the client and agent support the selected algorithms and transports before use. The test build used Net-SNMP 5.9.5.2 with OpenSSL 3, `--enable-blumenthal-aes --with-openssl --with-security-modules=tsm --with-transports=TLSTCP`. See the [Net-SNMP TLS guide](https://www.net-snmp.org/wiki/index.php/TUT:Using_TLS).

Stream polls run a bounded client process, with no shell and no passphrase or private key in its arguments. The agent response uses Net-SNMP scalar text formatting. Test string escaping, binary values and numeric JSONata expressions before converting existing monitors. The client reads credentials in a private temporary directory. Use a private, memory-backed temporary filesystem and protect backups. Abnormal process termination can leave temporary files behind. The database holds these credentials like other monitor secrets, without additional encryption at rest. Restrict administrative access. USM settings use the existing monitor config. The public monitor representation omits both passphrases.

TLS requires an OpenSSL build that honours the supplied per-process minimum protocol policy. Run the interoperability checks with the exact deployed binaries after installation and upgrades. Hold TLS deployment on any failure, including a TLS 1.2 handshake or a mismatched certificate accepted by the client.

## Test in isolation

Use a disposable Linux user with Node 26, project dependencies, OpenSSL, snmpget and snmpd. Run these commands from the checkout root.

```sh
node --import=tsx --import=./test/setup.ts --test test/backend-test/test-snmp-security.js test/backend-test/test-monitor-config.ts
bash test/snmp/interop.sh
SNMP_TEST_TLS=TLSv1.2 bash test/snmp/interop.sh
```

The second command creates short-lived synthetic credentials, starts a loopback-only agent on UDP/TCP 43161 and TLS 43162, and removes the fixture on exit. Two additional ephemeral loopback listeners verify the negotiated TLS version independently of the agent. The checks require successful legacy and v3 reads, incorrect user keys to fail, TLS 1.3 and TLS 1.2 connections and rejection of a different agent certificate. Keep the sample credentials exclusive to this fixture.
