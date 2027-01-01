/*
 * Copyright (c) 2024-2027 GraphDefined GmbH <achim.friedland@graphdefined.com>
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

// The standalone "TOTP" HTTP request header (totp-http-authentication.md,
// section 6):
//
//     TOTP: <0|1> <token>
//
// 0 = raw token, 1 = TLS v1.3 channel-bound token.
// OWS (SP / HTAB) only around the field value; exactly one SP (0x20) between
// the type digit and the value; value is 1*VCHAR (0x21..0x7E).

/** The type digit of a standalone "TOTP" request header (0 = raw, 1 = TLS channel binding). */
export type TOTPHeaderType = 0 | 1;

/** A parsed standalone "TOTP" HTTP request header. */
export interface TOTPHTTPHeader {
    /** 0 for a raw token, 1 for a TLS v1.3 channel-bound token. */
    type:   TOTPHeaderType;
    /** The token (visible ASCII, 1*VCHAR). */
    value:  string;
}

function isVCharString(value: string): boolean {

    if (value.length === 0)
        return false;

    for (let i = 0; i < value.length; i++) {
        const code = value.charCodeAt(i);
        if (code < 0x21 || code > 0x7E)
            return false;
    }

    return true;

}

/**
 * Formats a standalone "TOTP" HTTP request header value (`0 <token>` or `1 <token>`).
 * Throws when `type` is not `0` or `1`, or `value` is empty or contains non-VCHAR characters.
 */
export function formatTOTPHeader(header: TOTPHTTPHeader): string {

    // eslint-disable-next-line @typescript-eslint/no-unnecessary-condition
    if (header?.type !== 0 && header?.type !== 1)
        throw new Error("The TOTP HTTP header type must be 0 (raw) or 1 (TLS channel binding)!");

    if (typeof header.value !== "string" || !isVCharString(header.value))
        throw new Error("The TOTP HTTP header value must be a non-empty visible ASCII (VCHAR) string!");

    return `${header.type} ${header.value}`;

}

/**
 * Parses a standalone "TOTP" HTTP request header value (section 6.1).
 * Trims surrounding HTTP OWS (SP/HTAB) only and requires `("0" / "1") SP 1*VCHAR`.
 */
export function parseTOTPHeader(header: string): TOTPHTTPHeader {

    if (typeof header !== "string")
        throw new Error("The given header is not a valid TOTP HTTP header!");

    const text = header.replace(/^[ \t]+|[ \t]+$/g, "");

    if (text.length < 3)
        throw new Error("The given header is too short to be a valid TOTP HTTP header!");

    const typeChar = text[0];

    if (typeChar !== "0" && typeChar !== "1")
        throw new Error("The TOTP HTTP header type must be 0 or 1!");

    if (text[1] !== " ")
        throw new Error("The TOTP HTTP header must separate type and value with a single space!");

    const value = text.slice(2);

    if (!isVCharString(value))
        throw new Error("The TOTP HTTP header value must contain visible ASCII characters only!");

    return {
        type: typeChar === "0" ? 0 : 1,
        value
    };

}
