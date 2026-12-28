#!/usr/bin/env bash
set -eu
umask 077
root=$PWD
command -v snmpget >/dev/null
command -v snmpd >/dev/null
dir=$(mktemp -d)
export SNMPCONFPATH=$dir SNMP_PERSISTENT_DIR=$dir/state MIBS=
trap 'if test -n "${agent:-}"; then kill "$agent" 2>/dev/null || :; wait "$agent" || :; fi; rm -rf -- "$dir"' EXIT
cd "$dir"
mkdir -p tls/certs tls/private tls/ca-certs state
for name in manager agent untrusted; do
  openssl req -x509 -nodes -newkey rsa:2048 -keyout tls/private/$name.key -out tls/certs/$name.crt -days 1 -subj "/CN=$name" -addext subjectAltName=IP:127.0.0.1 2>/dev/null
done
printf 'createUser maxLength SHA-512 %s AES-256 %s\n' "$(printf 'a%.0s' {1..255})" "$(printf 'b%.0s' {1..255})" >snmpd.conf
cat >>snmpd.conf <<'EOF'
rouser maxLength priv
agentAddress udp:127.0.0.1:43161,tcp:127.0.0.1:43161,tlstcp:127.0.0.1:43162
sysLocation LocalFixture
rocommunity test-community 127.0.0.1
createUser plain
rouser plain noauth
createUser auth SHA-256 demoAuth256
rouser auth auth
createUser test256 SHA-256 demoAuth256 AES-256 demoPriv256
createUser test512 SHA-512 demoAuth512 AES-256 demoPriv512
rouser test256 priv
rouser test512 priv
createUser oldSha SHA fixtureAuth AES fixturePriv
createUser oldMd5 MD5 fixtureAuth AES fixturePriv
rouser oldSha priv
rouser oldMd5 priv
[snmp] localCert agent
[snmp] trustCert manager
certSecName 10 manager --cn
rouser -s tsm manager priv
EOF
export SNMP_TEST_TLS=${SNMP_TEST_TLS:-TLSv1.3}
[[ $SNMP_TEST_TLS == TLSv1.3 || $SNMP_TEST_TLS == TLSv1.2 ]]
cat > openssl.cnf <<EOF
openssl_conf = init
[init]
ssl_conf = ssl
[ssl]
system_default = policy
[policy]
MinProtocol = $SNMP_TEST_TLS
MaxProtocol = $SNMP_TEST_TLS
EOF
OPENSSL_CONF="$dir/openssl.cnf" snmpd -I -smux -f -Lo -C -c "$dir/snmpd.conf" -p "$dir/agent.pid" > log 2>&1 &
agent=$!
sleep 1
kill -0 "$agent" || { tail -n 8 log; exit 1; }
export TMPDIR=$dir
cd "$root"
node --import=tsx test/snmp/interop.js
