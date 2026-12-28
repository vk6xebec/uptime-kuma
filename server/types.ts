import type { Socket } from "socket.io";
import { z } from "zod";

/**
 * Config keys a client may write; anything else is dropped.
 */
export const monitorConfigSchema = z.object({
    snmpAuthPassphrase: z.string().max(255).optional(),
    snmpPrivPassphrase: z.string().max(255).optional(),
    snmpTransport: z.enum(["udp", "tcp", "tls"]).optional(),
    snmpSecurityLevel: z.enum(["noAuthNoPriv", "authNoPriv", "authPriv"]).optional(),
    snmpAuthProtocol: z.enum(["sha256", "sha512", "sha", "sha1", "md5"]).optional(),
    snmpPrivProtocol: z.enum(["aes", "aes128", "aes256b"]).optional(),
    snmpNotifications: z.boolean().optional(),
    snmpExpectHeartbeat: z.boolean().optional(),
    snmpSecurityName: z.string().max(32).optional(),
    snmpNotificationTransport: z.enum(["udp", "tcp", "tlstcp", "dtlsudp"]).optional(),
    snmpDownOid: z.string().max(512).optional(),
    snmpUpOid: z.string().max(512).optional(),
    systemServiceName: z.string().max(255).optional(),
});

export type MonitorConfig = z.infer<typeof monitorConfigSchema>;

/**
 * Monitor object as sent to and from the client; other columns pass through untouched.
 */
export interface MonitorObject {
    id?: number;
    name: string;
    type: string;
    active?: boolean;
    interval?: number;
    parent?: number | null;
    url?: string | null;
    hostname?: string | null;
    config: MonitorConfig;
    [key: string]: unknown;
}

export interface KumaSocket extends Socket {
    userID?: string;
}

export interface AuthenticatedSocket extends KumaSocket {
    userID: string;
}
