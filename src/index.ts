/*
 * Copyright (c) 2024-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.TS <https://github.com/Vanaheimr/TOTP.TS>
 *
 * Licensed under the Apache License, Version 2.0 (the "License");
 * you may not use this file except in compliance with the License.
 * You may obtain a copy of the License at
 *
 *     http://www.apache.org/licenses/LICENSE-2.0
 *
 * Unless required by applicable law or agreed to in writing, software
 * distributed under the License is distributed on an "AS IS" BASIS,
 * WITHOUT WARRANTIES OR CONDITIONS OF ANY KIND, either express or implied.
 * See the License for the specific language governing permissions and
 * limitations under the License.
 */

import { hmac }                         from "@noble/hashes/hmac.js";
import { sha256, sha384, sha512 }       from "@noble/hashes/sha2.js";
import { sha3_256, sha3_384, sha3_512 } from "@noble/hashes/sha3.js";

import { containsWhitespace, trimWhitespace } from "./whitespace.js";

export { formatTOTPAuthorization, parseTOTPAuthorization, type TOTPCredentials } from "./httpAuthentication.js";
export { formatTOTPHeader, parseTOTPHeader, type TOTPHeaderType, type TOTPHTTPHeader } from "./httpHeader.js";
export { formatTOTPConfig, parseTOTPConfig, type TOTPConfig } from "./config.js";
export { generateURL, processURLTemplate, type TOTPURLResult, type TOTPURLTemplateParams } from "./urlTemplate.js";

// The hash functions by the name the API takes. @noble/hashes rather than
// Node's crypto: this library has to run wherever a one-time password is
// needed - Node, a browser, a bundler's output, a service worker - and
// "node:crypto" is unavailable in three of those four. It is also what keeps
// the API synchronous: WebCrypto could do the HMAC in a browser, but only
// asynchronously, which would turn generateTOTPs() into a promise for every
// caller that ever existed.
const hashFunctions: Record<TOTPHashAlgorithm, Parameters<typeof hmac.create>[0]> = {
    "sha256":   sha256,
    "sha384":   sha384,
    "sha512":   sha512,
    "sha3-256": sha3_256,
    "sha3-384": sha3_384,
    "sha3-512": sha3_512
};

const utf8 = new TextEncoder();

/** The default validity time of a token, in seconds. */
export const DEFAULT_VALIDITY_TIME:  number            = 30;
/** The default length of a token, in characters. */
export const DEFAULT_TOTP_LENGTH:    number            = 12;
/** The default alphabet: Base62 (digits, lowercase, uppercase). */
export const DEFAULT_ALPHABET:       string            = "0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ";
/** The default HMAC hash algorithm. */
export const DEFAULT_HASH_ALGORITHM: TOTPHashAlgorithm = "sha256";

/** The TLS exporter label for TOTP channel binding (RFC 8446 section 7.5). */
export const TLS_EXPORTER_LABEL  = "EXPORTER-Time-Based-One-Time-Password-v1";

/** The RECOMMENDED length of the TLS exporter material, in bytes. */
export const TLS_EXPORTER_LENGTH = 32;

export type TOTPHashAlgorithm = "sha256" | "sha384" | "sha512" | "sha3-256" | "sha3-384" | "sha3-512";

export interface GenerateTOTPOptions {
    sharedSecret:          string;
    validityTime?:         number | null;
    totpLength?:           number | null;
    alphabet?:             string | null;
    timestamp?:            Date   | number | null;
    hashAlgorithm?:        TOTPHashAlgorithm | null;
    tlsExporterMaterial?:  Uint8Array | null;
}

export interface VerifyTOTPOptions extends GenerateTOTPOptions {
    /**
     * Whether the login takes tokens bound to the TLS session only. If true,
     * no token is accepted without tlsExporterMaterial.
     */
    tlsChannelBinding?:    boolean | null;
}

/**
 * The part of a TLS socket that channel binding needs - structurally typed,
 * so that this library stays free of "node:tls". Node's TLSSocket provides
 * both methods (`@types/node` types the optional third `context` argument as
 * required `Buffer`, so `context: never` accepts both Node's `TLSSocket` and
 * 2-argument implementations).
 */
export interface TLSExporter {
    getProtocol():           string | null;
    exportKeyingMaterial(length: number, label: string, context: never): Uint8Array;
}

export interface TOTPResult {
    previous:       string;
    current:        string;
    next:           string;
    remainingTime:  number;
    /** The Unix time, in seconds, at which `next` becomes the current token. */
    endTime:        number;
}

function calcTOTPSlot(slotBytes:            Uint8Array,
                      totpLength:           number,
                      alphabet:             string,
                      sharedSecret:         string,
                      hashAlgorithm:        TOTPHashAlgorithm,
                      tlsExporterMaterial:  Uint8Array | null): string {

    let currentHash = hmac(hashFunctions[hashAlgorithm], utf8.encode(sharedSecret), slotBytes);

    // TLS channel binding: a second HMAC over the first digest, keyed with
    // the exporter material, with the same hash algorithm. Empty material
    // means "no binding", never an HMAC with an empty key.
    if (tlsExporterMaterial !== null && tlsExporterMaterial.length > 0)
        currentHash = hmac(hashFunctions[hashAlgorithm], tlsExporterMaterial, currentHash);

    const offset = currentHash[currentHash.length - 1] & 0x0F;

    // Two properties of this loop are frozen parts of the token format — the
    // C# TOTPGenerator in Vanaheimr Hermod produces byte-identical tokens and
    // deployed verifiers depend on them (see README, "Security notes"):
    //
    //  * "% alphabet.length" has a modulo bias: with the default 62-character
    //    alphabet, 256 = 4*62 + 8, so the first eight alphabet characters are
    //    25% more likely than the rest. Do not "fix" this with rejection
    //    sampling — alphabets whose length divides 256 (e.g. the 64-character
    //    base64url set) have no bias at all.
    //
    //  * "% currentHash.length" reads the hash as a ring buffer: position
    //    i + hashLength repeats position i verbatim, so tokens longer than
    //    32/48/64 characters (sha256/sha384/sha512) gain no further entropy.
    let result = "";
    for (let i = 0; i < totpLength; i++)
        result += alphabet[currentHash[(offset + i) % currentHash.length] % alphabet.length];

    return result;

}

// The slot number as the eight big-endian bytes the HMAC is taken over -
// Buffer.alloc(8).writeBigUInt64BE() without Buffer, which exists in Node
// alone. DataView is the same eight bytes, everywhere.
function slotBytesOf(slot: bigint): Uint8Array {

    const bytes = new Uint8Array(8);

    new DataView(bytes.buffer).setBigUint64(0, slot, false);

    return bytes;

}

function normalizeTimestamp(timestamp: Date | number | null | undefined): number {

    if (timestamp === null || timestamp === undefined)
        return Date.now();

    if (timestamp instanceof Date)
        return timestamp.getTime();

    return timestamp;

}

export function generateTOTPs(options:                GenerateTOTPOptions): TOTPResult;

export function generateTOTPs(sharedSecret:           string,
                              validityTime?:          number | null,
                              totpLength?:            number | null,
                              alphabet?:              string | null,
                              timestamp?:             Date   | number | null,
                              hashAlgorithm?:         TOTPHashAlgorithm | null,
                              tlsExporterMaterial?:   Uint8Array | null): TOTPResult;

export function generateTOTPs(sharedSecretOrOptions:  string | GenerateTOTPOptions,
                              validityTime:           number | null = null,
                              totpLength:             number | null = null,
                              alphabet:               string | null = null,
                              timestamp:              Date   | number | null = null,
                              hashAlgorithm:          TOTPHashAlgorithm | null = null,
                              tlsExporterMaterial:    Uint8Array | null = null): TOTPResult {

    const options                 = typeof sharedSecretOrOptions === "string"
                                        ? {
                                              sharedSecret: sharedSecretOrOptions,
                                              validityTime,
                                              totpLength,
                                              alphabet,
                                              timestamp,
                                              hashAlgorithm,
                                              tlsExporterMaterial
                                          }
                                        : sharedSecretOrOptions;

    const normalizedValidityTime  =  options.validityTime ?? DEFAULT_VALIDITY_TIME;
    const normalizedTOTPLength    =  options.totpLength   ?? DEFAULT_TOTP_LENGTH;
    const normalizedTimestamp     =  normalizeTimestamp(options.timestamp);
    const normalizedHashAlgorithm =  options.hashAlgorithm ?? DEFAULT_HASH_ALGORITHM;
    const normalizedTLSMaterial   =  options.tlsExporterMaterial ?? null;

    // The type says string; a JavaScript caller says whatever it likes, and the
    // invalid-input vectors expect this function's own error message rather
    // than a TypeError from trimming nothing. The "??" is what keeps that
    // promise, so the rule is answered here rather than obeyed.
    // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition
    const sharedSecret            =  trimWhitespace(options.sharedSecret ?? "");
    const normalizedAlphabet      =  trimWhitespace(options.alphabet     ?? DEFAULT_ALPHABET);

    if (!sharedSecret)
        throw new Error("The given shared secret must not be null or empty!");

    if (containsWhitespace(sharedSecret))
        throw new Error("The given shared secret must not contain any whitespace characters!");

    if (sharedSecret.length < 16)
        throw new Error("The length of the given shared secret must be at least 16 characters!");

    if (!Number.isInteger(normalizedValidityTime) || normalizedValidityTime <= 0)
        throw new Error("The validity time must be a positive integer number of seconds!");

    if (!Number.isInteger(normalizedTOTPLength) || normalizedTOTPLength < 4 || normalizedTOTPLength > 255)
        throw new Error("The expected length of the TOTP must be between 4 and 255 characters!");

    if (!Number.isFinite(normalizedTimestamp) || normalizedTimestamp < 0)
        throw new Error("The timestamp must be a non-negative Unix timestamp in milliseconds!");

    if (!["sha256", "sha384", "sha512", "sha3-256", "sha3-384", "sha3-512"].includes(normalizedHashAlgorithm))
        throw new Error("The hash algorithm must be one of: sha256, sha384, sha512, sha3-256, sha3-384, sha3-512!");

    if (!normalizedAlphabet)
        throw new Error("The given alphabet must not be null or empty!");

    if (normalizedAlphabet.length < 4)
        throw new Error("The given alphabet must contain at least 4 characters!");

    // A token is made of UTF-16 code units: it would contain halves of such a character.
    if (/[\uD800-\uDFFF]/.test(normalizedAlphabet))
        throw new Error("The given alphabet must not contain any characters outside the Basic Multilingual Plane!");

    if (new Set(normalizedAlphabet).size !== normalizedAlphabet.length)
        throw new Error("The given alphabet must not contain duplicate characters!");

    if (containsWhitespace(normalizedAlphabet))
        throw new Error("The given alphabet must not contain any whitespace characters!");

    // A JavaScript caller may hand over a hex string or a plain array; either
    // would key the second HMAC with something the peer never derived.
    if (normalizedTLSMaterial !== null && !(normalizedTLSMaterial instanceof Uint8Array))
        throw new Error("The TLS exporter material must be a Uint8Array!");

    const currentUnixTime    = Math.floor(normalizedTimestamp / 1000);
    const currentSlot        = BigInt(Math.floor(currentUnixTime / normalizedValidityTime));
    const remainingTime      = normalizedValidityTime - (currentUnixTime % normalizedValidityTime);

    // BigInt.asUintN mirrors the unchecked UInt64 arithmetic of the C#
    // implementation: within the first slot after the Unix epoch, "previous"
    // wraps to slot 2^64 - 1 instead of throwing on -1n.
    const previousSlotBytes  = slotBytesOf(BigInt.asUintN(64, currentSlot - BigInt(1)));
    const currentSlotBytes   = slotBytesOf(currentSlot);
    const nextSlotBytes      = slotBytesOf(currentSlot + BigInt(1));

    return {
        previous:  calcTOTPSlot(previousSlotBytes, normalizedTOTPLength, normalizedAlphabet, sharedSecret, normalizedHashAlgorithm, normalizedTLSMaterial),
        current:   calcTOTPSlot(currentSlotBytes,  normalizedTOTPLength, normalizedAlphabet, sharedSecret, normalizedHashAlgorithm, normalizedTLSMaterial),
        next:      calcTOTPSlot(nextSlotBytes,     normalizedTOTPLength, normalizedAlphabet, sharedSecret, normalizedHashAlgorithm, normalizedTLSMaterial),
        remainingTime,
        endTime:   currentUnixTime + remainingTime
    };

}

// 0 if both are the same. Takes the same time wherever they differ: how much of
// a guess was right must not show. Compares UTF-16 code units, which is what a
// token is made of, and visits every character of the expected token - whose
// length is no secret.
function differenceOf(expected: string, presented: string): number {

    let difference = expected.length ^ presented.length;

    // Beyond the end of a shorter one charCodeAt() is NaN, which "^" takes for
    // 0: harmless, as the lengths differ already.
    for (let i = 0; i < expected.length; i++)
        difference |= expected.charCodeAt(i) ^ presented.charCodeAt(i);

    return difference;

}

/**
 * Whether a token somebody presented is the one of the previous, the current
 * or the next time slot - the acceptance window of the specification, which
 * MUST NOT be wider. Takes the options of generateTOTPs(), and compares the
 * token exactly and in constant time.
 *
 * With tlsExporterMaterial only a token bound to that TLS session is
 * accepted, without it only a raw one. A login configured for channel binding
 * should say so with tlsChannelBinding: then a connection without exporter
 * material gets nobody in, instead of downgrading the login to raw tokens.
 *
 * Throws where generateTOTPs() does: when the options are invalid, never
 * because of the token.
 *
 * An accepted token stays valid until its slot has left the window. Where
 * replay matters and the token is not bound, remember it that long; and limit
 * the rate of failed attempts. Both need a memory this function does not have.
 */
export function verifyTOTP(totp:     string,
                           options:  VerifyTOTPOptions): boolean {

    const totps      = generateTOTPs(options);
    const cannotBind = (options.tlsChannelBinding ?? false) && (options.tlsExporterMaterial?.length ?? 0) === 0;

    // A JavaScript caller may pass on a header that was not there.
    if (typeof totp !== "string")
        return false;

    // All three, always: no "||", which would stop at the first match.
    const previous = differenceOf(totps.previous, totp);
    const current  = differenceOf(totps.current,  totp);
    const next     = differenceOf(totps.next,     totp);

    return !cannotBind && (previous === 0 || current === 0 || next === 0);

}

/**
 * Derives the TLS exporter material for channel binding from a TLS socket,
 * e.g. Node's TLSSocket: label TLS_EXPORTER_LABEL, empty context, 32 bytes
 * by default. Both ends of the connection derive the same bytes.
 *
 * Throws unless the connection is TLS v1.3 - earlier versions have no
 * exporter with the properties channel binding relies on, and a verifier
 * that cannot bind MUST reject a bound token rather than verify it as raw.
 */
export function tlsExporterMaterialOf(socket:  TLSExporter,
                                      length:  number = TLS_EXPORTER_LENGTH): Uint8Array {

    const protocol = socket.getProtocol();

    if (protocol !== "TLSv1.3")
        throw new Error(`TLS channel binding requires TLS v1.3, but the connection uses ${protocol ?? "no TLS"}!`);

    if (!Number.isInteger(length) || length <= 0)
        throw new Error("The length of the TLS exporter material must be a positive integer number of bytes!");

    // Omitting the context is the empty context under TLS v1.3 (RFC 8446
    // section 7.5), which is what the specification asks for.
    return (socket.exportKeyingMaterial as (length: number, label: string) => Uint8Array)(
        length,
        TLS_EXPORTER_LABEL
    );

}
