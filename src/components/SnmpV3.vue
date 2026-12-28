<template>
    <div class="my-3">
        <label for="snmp-transport" class="form-label">{{ $t("snmpTransport") }}</label>
        <select id="snmp-transport" v-model="monitor.config.snmpTransport" class="form-select" @change="updatePort">
            <option value="udp">UDP (USM)</option>
            <option value="tcp">TCP (USM)</option>
            <option value="tls">TLS 1.3 / 1.2 (TSM)</option>
        </select>
        <div v-if="monitor.config.snmpTransport !== 'udp'" class="form-text">{{ $t("snmpNativeHelp") }}</div>
    </div>
    <template v-if="monitor.config.snmpTransport === 'tls'">
        <div class="my-3">
            <label for="snmp-agent" class="form-label">{{ $t("snmpAgentCertificate") }}</label>
            <textarea id="snmp-agent" v-model="monitor.tlsCa" class="form-control" required></textarea>
        </div>
        <div class="my-3">
            <label for="snmp-client" class="form-label">{{ $t("snmpClientCertificate") }}</label>
            <textarea id="snmp-client" v-model="monitor.tlsCert" class="form-control" required></textarea>
        </div>
        <div class="my-3">
            <label for="snmp-key" class="form-label">{{ $t("snmpClientKey") }}</label>
            <textarea
                id="snmp-key"
                v-model="monitor.tlsKey"
                autocomplete="off"
                class="form-control"
                required
            ></textarea>
        </div>
    </template>
    <template v-else>
        <div class="my-3">
            <label for="snmp_v3_username" class="form-label">{{ $t("snmpV3Username") }}</label>
            <input
                id="snmp_v3_username"
                v-model="monitor.snmpV3Username"
                class="form-control"
                required
                maxlength="32"
            />
        </div>
        <div class="my-3">
            <label for="snmp-level" class="form-label">{{ $t("snmpSecurityLevel") }}</label>
            <select id="snmp-level" v-model="monitor.config.snmpSecurityLevel" class="form-select">
                <option value="noAuthNoPriv">noAuthNoPriv</option>
                <option value="authNoPriv">authNoPriv</option>
                <option value="authPriv">authPriv</option>
            </select>
        </div>
        <template v-if="monitor.config.snmpSecurityLevel !== 'noAuthNoPriv'">
            <label for="snmp-auth" class="form-label">{{ $t("snmpAuthProtocol") }}</label>
            <select id="snmp-auth" v-model="monitor.config.snmpAuthProtocol" class="form-select mb-3">
                <option value="sha256">SHA-256</option>
                <option value="sha512">SHA-512</option>
                <option value="sha">SHA (SHA-1)</option>
                <option value="sha1">SHA1 (SHA-1)</option>
                <option value="md5">MD5</option>
            </select>
            <div
                v-if="['md5', 'sha', 'sha1'].includes(monitor.config.snmpAuthProtocol)"
                class="alert alert-warning"
                role="alert"
            >
                {{ $t("snmpLegacyAuthWarning") }}
            </div>
            <label class="form-label">{{ $t("snmpAuthPassphrase") }}</label>
            <HiddenInput
                v-model="monitor.config.snmpAuthPassphrase"
                :maxlength="255"
                required
                @paste="checkPaste($event, $t('snmpPassphraseTooLong'))"
                @input="$event.target.setCustomValidity('')"
            />
            <template v-if="monitor.config.snmpSecurityLevel === 'authPriv'">
                <label for="snmp-priv" class="form-label">{{ $t("snmpPrivProtocol") }}</label>
                <select id="snmp-priv" v-model="monitor.config.snmpPrivProtocol" class="form-select mb-3">
                    <option value="aes">AES (AES-128)</option>
                    <option value="aes128">AES-128</option>
                    <option value="aes256b">AES-256 (Blumenthal)</option>
                </select>
                <label class="form-label">{{ $t("snmpPrivPassphrase") }}</label>
                <HiddenInput
                    v-model="monitor.config.snmpPrivPassphrase"
                    :maxlength="255"
                    required
                    @paste="checkPaste($event, $t('snmpPassphraseTooLong'))"
                    @input="$event.target.setCustomValidity('')"
                />
            </template>
            <div class="form-text">{{ $t("snmpPassphraseHelp") }}</div>
        </template>
    </template>
</template>

<script setup>
/* global defineModel */
import HiddenInput from "./HiddenInput.vue";

const monitor = defineModel({ type: Object, required: true });
const config = monitor.value.config;
config.snmpTransport ??= "udp";
config.snmpSecurityLevel ??= "noAuthNoPriv";
config.snmpAuthProtocol ??= "sha256";
config.snmpPrivProtocol ??= "aes256b";

/**
 * @param {ClipboardEvent} event Passphrase paste
 * @param {string} message Localized length warning
 * @returns {void}
 */
function checkPaste(event, message) {
    const input = event.target;
    const selected = input.selectionEnd - input.selectionStart;
    if (input.value.length - selected + event.clipboardData.getData("text/plain").length > input.maxLength) {
        event.preventDefault();
        input.setCustomValidity(message);
        input.reportValidity();
    }
}

/**
 * Preserve custom ports when switching between USM and TSM.
 * @returns {void}
 */
function updatePort() {
    if ([161, 10161].includes(Number(monitor.value.port))) {
        monitor.value.port = config.snmpTransport === "tls" ? "10161" : "161";
    }
}
</script>
