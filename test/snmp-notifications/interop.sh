#!/usr/bin/env bash
# SA-11. Run unprivileged on Linux. All credential material is synthetic.
set -euo pipefail
umask 077
root=$PWD
transport=$1
bits=$2
port=43166
endpoint="$transport:127.0.0.1:$port"
dir=$(mktemp -d)
cd "$dir"
cleanup() {
    for process in "${receiver:-}" "${sink:-}"; do
        if [[ -n "$process" ]]; then
            kill "$process" 2>/dev/null || true
            wait "$process" || true
        fi
    done
    rm -rf -- "$dir"
}
trap cleanup EXIT
export SNMPCONFPATH=$dir MIBS= SNMP_PERSISTENT_DIR=$dir/state
mkdir state
cp "$root/extra/snmp-notifications/forward.js" forward.js
cat > receiver.conf <<'EOF'
format execute %s|%S|%u|%b|%P\n%V\n%v\n
EOF
echo "traphandle default node $dir/forward.js $dir/url" >> receiver.conf

case "$transport" in
    udp|tcp)
        [[ $bits == 256 || $bits == 512 ]]
        name=fixture$bits
        engine=0x80001F88803132333435363738
        cat >> receiver.conf <<EOF
engineID kuma-test
createUser -e $engine $name SHA-$bits demoAuth$bits AES-256 demoPriv$bits
createUser $name SHA-$bits demoAuth$bits AES-256 demoPriv$bits
authUser execute -s usm $name priv
EOF
        printf 'defAuthPassphrase demoAuth%s\ndefPrivPassphrase demoPriv%s\n' "$bits" "$bits" > snmp.conf
        security=(-u "$name" -a "SHA-$bits" -x AES-256)
        trapArgs=(-e "$engine")
        ;;
    tlstcp|dtlsudp)
        name=manager
        mkdir -p tls/{private,certs,ca-certs}
        for peer in manager agent other; do
            openssl req -x509 -nodes -newkey rsa:2048 -keyout "tls/private/$peer.key" \
                -out "tls/certs/$peer.crt" -days 1 -subj "/CN=$peer" \
                -addext subjectAltName=IP:127.0.0.1 2>cert.log || { tail -5 cert.log; exit 1; }
        done
        cat >> receiver.conf <<'EOF'
[snmp] localCert agent
[snmp] trustCert manager
[snmptrapd] certSecName 10 manager --cn
authUser execute -s tsm manager priv
EOF
        version=TLSv1.3
        if [[ $transport == dtlsudp ]]; then version=DTLSv1.3; fi
        cat > openssl.cnf <<EOF
openssl_conf=init
config_diagnostics=1
[init]
ssl_conf=ssl
[ssl]
system_default=policy
[policy]
MinProtocol=$version
MaxProtocol=$version
EOF
        export OPENSSL_CONF=$dir/openssl.cnf
        security=(-T our_identity=manager -T their_identity=agent)
        trapArgs=()
        ;;
    *) exit 2 ;;
esac
node "$root/test/snmp-notifications/sink.js" "$transport" "$name" &
sink=$!
for attempt in {1..100}; do [[ -s url ]] && break; sleep .1; done
test -s url
snmptrapd -n -f -On -Lo -C -c "$dir/receiver.conf" -p "$dir/pid" "$endpoint" > receiver.log 2>&1 &
receiver=$!
sleep 1
kill -0 "$receiver" || { tail -8 receiver.log; exit 1; }

send() {
    timeout 12 snmptrap -t 5 -r 0 -v3 -l authPriv "${security[@]}" "$@"
}
oid=1.3.6.1.6.3.1.1.5
send "${trapArgs[@]}" "$endpoint" 123 "$oid.3" || { tail -8 receiver.log; exit 1; }
for attempt in {1..60}; do [[ -s received ]] && break; sleep .1; done
grep -qx 'TRAP down' received || { tail -8 receiver.log; exit 1; }
# -Ci requires an actual response. A successful local send alone cannot pass.
send -Ci "$endpoint" 345 "$oid.4" || { tail -8 receiver.log; exit 1; }
for attempt in {1..60}; do grep -qx 'INFORM up' received && break; sleep .1; done
diff -u <(printf 'TRAP down\nINFORM up\n') received
echo "PASS $transport $bits TRAP down, INFORM up and acknowledged"

if [[ $transport == udp || $transport == tcp ]]; then
    # The same valid user without privacy must not reach the handler.
    timeout 6 snmptrap -v3 -l authNoPriv "${security[@]}" "${trapArgs[@]}" "$endpoint" 400 "$oid.3"
    sleep .5
    test "$(wc -l < received)" -eq 2
    echo "PASS rejected authNoPriv trap"
    sed -i 's/demoAuth/wrongAuth/' snmp.conf
else
    security=(-T our_identity=other -T their_identity=agent)
fi
if send -Ci "$endpoint" 400 "$oid.3" >/dev/null 2>&1; then
    echo "Unexpected successful INFORM with untrusted credentials" >&2
    exit 1
fi
sleep .3
test "$(wc -l < received)" -eq 2
echo "PASS rejected unauthorized notification"

if [[ $transport == tlstcp || $transport == dtlsudp ]]; then
    family=tls
    if [[ $transport == dtlsudp ]]; then family=dtls; fi
    probe() {
        env -u OPENSSL_CONF timeout 5 openssl s_client -brief "-${family}1_$1" \
            -connect "127.0.0.1:$port" -CAfile tls/certs/agent.crt -verify_return_error \
            -verify_ip 127.0.0.1 -cert tls/certs/manager.crt -key tls/private/manager.key \
            </dev/null > "version$1.log" 2>&1
    }
    probe 3 || true
    grep -F "Protocol version: $version" version3.log || { tail -5 version3.log; exit 1; }
    grep -F "Verification: OK" version3.log
    if probe 2 || grep -q "CONNECTION ESTABLISHED" version2.log; then
        echo "Older protocol accepted" >&2
        exit 1
    fi
    if grep -Eqi "unknown option|unknown flag|unrecognized option|no protocols available" version2.log; then
        echo "Cannot test protocol downgrade with this client" >&2
        exit 1
    fi
    kill -0 "$receiver"
    echo "PASS $family 1.2 did not negotiate"
fi
