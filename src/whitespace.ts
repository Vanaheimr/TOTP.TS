/*
 * Copyright (c) 2024-2026 GraphDefined GmbH <achim.friedland@graphdefined.com>
 * This file is part of TOTP.TS <https://github.com/OpenChargingCloud/TOTP.TS>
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

// What the token format specification calls whitespace (section 3): trimmed
// from both ends of a shared secret, of an alphabet and of a login. Not
// String.prototype.trim() and \s: those take U+FEFF for whitespace and U+0085
// for a character like any other, C# has it the other way round - and one
// shared secret yielded two different tokens.
const WHITESPACE             = "\t\n\v\f\r \u00A0\u1680" +
                               "\u2000\u2001\u2002\u2003\u2004\u2005\u2006\u2007\u2008\u2009\u200A" +
                               "\u2028\u2029\u202F\u205F\u3000";

// Whitespace to some languages and an ordinary character to others: the next
// line character and the byte order mark. Never trimmed, but rejected
// wherever they stand.
const AMBIGUOUS_WHITESPACE   = "\u0085\uFEFF";

export function trimWhitespace(text: string): string {

    let start = 0;
    let end   = text.length;

    while (start < end && WHITESPACE.includes(text[start]))
        start++;

    while (end > start && WHITESPACE.includes(text[end - 1]))
        end--;

    return text.slice(start, end);

}

function containsOneOf(characters: string, text: string): boolean {

    for (const character of characters)
        if (text.includes(character))
            return true;

    return false;

}

/** Whether whitespace is in the text, or a character that only some languages take for it. */
export function containsWhitespace(text: string): boolean {
    return containsOneOf(WHITESPACE + AMBIGUOUS_WHITESPACE, text);
}

/** Whether a character is in the text that only some languages take for whitespace. */
export function containsAmbiguousWhitespace(text: string): boolean {
    return containsOneOf(AMBIGUOUS_WHITESPACE, text);
}
