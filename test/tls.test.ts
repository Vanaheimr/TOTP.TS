import { createSign, generateKeyPairSync } from "node:crypto";
import tls from "node:tls";

import { describe, expect, it } from "vitest";

import { generateTOTPs, tlsExporterMaterialOf, verifyTOTP } from "../src/index.js";

// Minimal DER/ASN.1 encoder to build an ephemeral self-signed P-256 X.509 v3
// certificate purely in-memory using node:crypto (no openssl binary or static keys).
function derLen(length: number): Uint8Array {
    if (length < 0x80)
        return Uint8Array.of(length);
    const bytes: number[] = [];
    for (let n = length; n > 0; n >>= 8)
        bytes.unshift(n & 0xFF);
    return Uint8Array.of(0x80 | bytes.length, ...bytes);
}

function derConcat(...parts: Uint8Array[]): Uint8Array {
    const total = parts.reduce((sum, p) => sum + p.length, 0);
    const out = new Uint8Array(total);
    let offset = 0;
    for (const part of parts) {
        out.set(part, offset);
        offset += part.length;
    }
    return out;
}

function derTag(tag: number, content: Uint8Array): Uint8Array {
    return derConcat(Uint8Array.of(tag), derLen(content.length), content);
}

function derInt(value: Uint8Array): Uint8Array {
    const needsPad = value.length === 0 || (value[0] & 0x80) !== 0;
    return derTag(0x02, needsPad ? derConcat(Uint8Array.of(0), value) : value);
}

function derBitString(bytes: Uint8Array): Uint8Array {
    return derTag(0x03, derConcat(Uint8Array.of(0), bytes));
}

function derOid(bytes: number[]): Uint8Array {
    return derTag(0x06, Uint8Array.from(bytes));
}

function derUtcTime(date: Date): Uint8Array {
    const pad = (n: number): string => String(n).padStart(2, "0");
    const text =
        pad(date.getUTCFullYear() % 100) +
        pad(date.getUTCMonth() + 1) +
        pad(date.getUTCDate()) +
        pad(date.getUTCHours()) +
        pad(date.getUTCMinutes()) +
        pad(date.getUTCSeconds()) + "Z";
    return derTag(0x17, new TextEncoder().encode(text));
}

function createSelfSignedPem(): { cert: string; key: string } {
    const { publicKey, privateKey } = generateKeyPairSync("ec", { namedCurve: "P-256" });
    const spki = new Uint8Array(publicKey.export({ type: "spki", format: "der" }));
    const keyPem = privateKey.export({ type: "pkcs8", format: "pem" });

    // ecdsa-with-SHA256 OID: 1.2.840.10045.4.3.2
    const sigAlg = derTag(0x30, derOid([0x2A, 0x86, 0x48, 0xCE, 0x3D, 0x04, 0x03, 0x02]));
    // CN=localhost (OID 2.5.4.3)
    const cn = derTag(0x30, derConcat(derOid([0x55, 0x04, 0x03]), derTag(0x0C, new TextEncoder().encode("localhost"))));
    const name = derTag(0x30, derTag(0x31, cn));

    const notBefore = new Date(Date.now() - 60_000);
    const notAfter = new Date(Date.now() + 24 * 60 * 60 * 1000);
    const validity = derTag(0x30, derConcat(derUtcTime(notBefore), derUtcTime(notAfter)));

    const tbs = derTag(
        0x30,
        derConcat(
            derTag(0xA0, derInt(Uint8Array.of(2))), // v3
            derInt(Uint8Array.of(1)),               // serial 1
            sigAlg,
            name,
            validity,
            name,
            spki
        )
    );

    const signer = createSign("SHA256");
    signer.update(tbs);
    const signature = new Uint8Array(signer.sign(privateKey));
    const certDer = derTag(0x30, derConcat(tbs, sigAlg, derBitString(signature)));

    const b64 = Buffer.from(certDer).toString("base64").replace(/.{1,64}/g, "$&\n");
    return {
        cert: `-----BEGIN CERTIFICATE-----\n${b64}-----END CERTIFICATE-----\n`,
        key: keyPem
    };
}

describe("Node TLS v1.3 channel binding end-to-end", () => {

    it("derives identical exporter material on client and server sockets and verifies bound tokens", async () => {
        const { cert, key } = createSelfSignedPem();

        let serverMaterial: Uint8Array | null = null;
        let clientMaterial: Uint8Array | null = null;

        const serverReady = new Promise<void>((resolve, reject) => {
            const server = tls.createServer(
                { key, cert, minVersion: "TLSv1.3", maxVersion: "TLSv1.3" },
                socket => {
                    try {
                        serverMaterial = tlsExporterMaterialOf(socket);
                        socket.end();
                    } catch (err) {
                        reject(err instanceof Error ? err : new Error(String(err)));
                    }
                }
            );

            server.on("error", reject);
            server.listen(0, "127.0.0.1", () => {
                const address = server.address();
                if (address === null || typeof address === "string") {
                    reject(new Error("Unexpected server address"));
                    return;
                }

                const client = tls.connect(
                    {
                        host: "127.0.0.1",
                        port: address.port,
                        ca: cert,
                        servername: "localhost",
                        minVersion: "TLSv1.3",
                        maxVersion: "TLSv1.3"
                    },
                    () => {
                        try {
                            clientMaterial = tlsExporterMaterialOf(client);
                        } catch (err) {
                            reject(err instanceof Error ? err : new Error(String(err)));
                        }
                    }
                );

                client.on("error", reject);
                client.on("close", () => {
                    server.close(() => { resolve(); });
                });
            });
        });

        await serverReady;

        expect(clientMaterial).not.toBeNull();
        expect(serverMaterial).not.toBeNull();
        expect(clientMaterial).toHaveLength(32);
        expect(clientMaterial).toEqual(serverMaterial);

        const sharedSecret = "secure!Charging!";
        const timestamp = 1716423785000;
        const bound = generateTOTPs({ sharedSecret, timestamp, tlsExporterMaterial: clientMaterial }).current;
        const raw = generateTOTPs({ sharedSecret, timestamp }).current;

        expect(verifyTOTP(bound, { sharedSecret, timestamp, tlsExporterMaterial: serverMaterial, tlsChannelBinding: true })).toBe(true);
        expect(verifyTOTP(raw,   { sharedSecret, timestamp, tlsExporterMaterial: serverMaterial, tlsChannelBinding: true })).toBe(false);
    });

});
