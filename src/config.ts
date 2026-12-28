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

// JSON configuration representation (totp-token-format.md, Appendix B).

import type { TOTPHashAlgorithm } from "./index.js";
import { containsAmbiguousWhitespace, trimWhitespace } from "./whitespace.js";

/** A TOTP configuration object (token format specification, Appendix B). */
export interface TOTPConfig {
    sharedSecret:        string;
    validityTime?:       number;
    length?:             number;
    alphabet?:           string;
    tlsChannelBinding?:  boolean;
    hashAlgorithm?:      TOTPHashAlgorithm;
}

const VALID_ALGORITHMS: ReadonlySet<string> = new Set([
    "sha256", "sha384", "sha512",
    "sha3-256", "sha3-384", "sha3-512"
]);

/**
 * Parses a TOTP configuration from a JSON string or plain object following
 * Appendix B of the token format specification. Also accepts the legacy
 * `totpLength` field when `length` is absent (never both at once).
 */
export function parseTOTPConfig(input: string | Record<string, unknown>): TOTPConfig {

    const raw: unknown = typeof input === "string" ? JSON.parse(input) : input;

    if (raw === null || typeof raw !== "object" || Array.isArray(raw))
        throw new Error("The given TOTP config must be a JSON object!");

    const obj = raw as Record<string, unknown>;

    if (typeof obj.sharedSecret !== "string")
        throw new Error("The given shared secret must not be null or empty!");

    if (containsAmbiguousWhitespace(obj.sharedSecret))
        throw new Error("The given shared secret must not contain any whitespace characters!");

    const sharedSecret = trimWhitespace(obj.sharedSecret);

    if (sharedSecret.length === 0)
        throw new Error("The given shared secret must not be null or empty!");

    const config: TOTPConfig = { sharedSecret };

    if (obj.validityTime !== undefined && obj.validityTime !== null) {
        if (typeof obj.validityTime !== "number" || !Number.isInteger(obj.validityTime) || obj.validityTime <= 0)
            throw new Error("The validity time must be a positive integer number of seconds!");
        config.validityTime = obj.validityTime;
    }

    const hasLength     = obj.length     !== undefined && obj.length     !== null;
    const hasTotpLength = obj.totpLength !== undefined && obj.totpLength !== null;

    if (hasLength && hasTotpLength)
        throw new Error("The given JSON object must not contain both 'length' and 'totpLength'!");

    if (hasLength || hasTotpLength) {
        const value = hasLength ? obj.length : obj.totpLength;
        if (typeof value !== "number" || !Number.isInteger(value) || value < 4 || value > 255)
            throw new Error("The expected length of the TOTP must be between 4 and 255 characters!");
        config.length = value;
    }

    if (obj.alphabet !== undefined && obj.alphabet !== null) {
        if (typeof obj.alphabet !== "string")
            throw new Error("The given alphabet must be a string!");
        config.alphabet = obj.alphabet;
    }

    if (obj.tlsChannelBinding !== undefined && obj.tlsChannelBinding !== null) {
        if (typeof obj.tlsChannelBinding !== "boolean")
            throw new Error("The tlsChannelBinding field must be a boolean!");
        config.tlsChannelBinding = obj.tlsChannelBinding;
    }

    if (obj.hashAlgorithm !== undefined && obj.hashAlgorithm !== null) {
        if (typeof obj.hashAlgorithm !== "string" || !VALID_ALGORITHMS.has(obj.hashAlgorithm))
            throw new Error("The hash algorithm must be one of: sha256, sha384, sha512, sha3-256, sha3-384, sha3-512!");
        config.hashAlgorithm = obj.hashAlgorithm as TOTPHashAlgorithm;
    }

    return config;

}

/**
 * Serializes a TOTP configuration to a canonical Appendix B plain object
 * (omitting undefined optional fields).
 */
export function formatTOTPConfig(config: TOTPConfig): Record<string, unknown> {

    const result: Record<string, unknown> = {
        sharedSecret: config.sharedSecret
    };

    if (config.validityTime      !== undefined) result.validityTime      = config.validityTime;
    if (config.length            !== undefined) result.length            = config.length;
    if (config.alphabet          !== undefined) result.alphabet          = config.alphabet;
    if (config.tlsChannelBinding !== undefined) result.tlsChannelBinding = config.tlsChannelBinding;
    if (config.hashAlgorithm     !== undefined) result.hashAlgorithm     = config.hashAlgorithm;

    return result;

}
