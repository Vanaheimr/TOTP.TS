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

// OCPP 2.1 / Open Charging Cloud URL template expansion for dynamic QR codes.

import { generateTOTPs, type GenerateTOTPOptions } from "./index.js";

/** Optional placeholder values for OCPP / Open Charging Cloud QR code URL templates. */
export interface TOTPURLTemplateParams {
    version?:            string;
    chargingStationId?:  string;
    evseId?:             string;
    connectorId?:        string;
    evRoamingEVSEId?:    string;
    maxPower?:           string | number;
    maxEnergy?:          string | number;
    maxTime?:            string | number;
    maxSoC?:             string | number;
    maxCost?:            string;
    tariffId?:           string;
    chargingProfile?:    string;
    endTime?:            string;
    uiLanguage?:         string;
    currency?:           string;
    signature?:          string;
}

/** Result of generating a dynamic TOTP URL. */
export interface TOTPURLResult {
    current:        string;
    remainingTime:  number;
    endTime:        number;
}

function replaceAllCaseInsensitive(text: string, placeholder: string, value: string): string {
    const escaped = placeholder.replace(/[.*+?^${}()|[\]\\]/g, "\\$&");
    return text.replace(new RegExp(escaped, "gi"), () => value);
}

/**
 * Expands `{TOTP}` and optional OCPP / Open Charging Cloud placeholders in a
 * URL template case-insensitively. Absent optional placeholders expand to `""`.
 */
export function processURLTemplate(urlTemplate:  string,
                                   totp:         string,
                                   params:       TOTPURLTemplateParams = {}): string {

    const pairs: [string, string][] = [
        ["{TOTP}",              totp],
        ["{version}",           params.version           ?? ""],
        ["{chargingstationid}", params.chargingStationId ?? ""],
        ["{evseId}",            params.evseId            ?? ""],
        ["{evse}",              params.evseId            ?? ""],
        ["{connectorId}",       params.connectorId       ?? ""],
        ["{evRoamingEVSEId}",   params.evRoamingEVSEId   ?? ""],
        ["{roamingevseid}",     params.evRoamingEVSEId   ?? ""],
        ["{maxPower}",          params.maxPower  !== undefined ? String(params.maxPower)  : ""],
        ["{maxEnergy}",         params.maxEnergy !== undefined ? String(params.maxEnergy) : ""],
        ["{maxTime}",           params.maxTime   !== undefined ? String(params.maxTime)   : ""],
        ["{maxSoC}",            params.maxSoC    !== undefined ? String(params.maxSoC)    : ""],
        ["{maxCost}",           params.maxCost           ?? ""],
        ["{tariffId}",          params.tariffId          ?? ""],
        ["{chargingProfile}",   params.chargingProfile   ?? ""],
        ["{endTime}",           params.endTime           ?? ""],
        ["{uiLanguage}",        params.uiLanguage        ?? ""],
        ["{currency}",          params.currency          ?? ""],
        ["{signature}",         params.signature         ?? ""]
    ];

    let result = urlTemplate;
    for (const [placeholder, value] of pairs)
        result = replaceAllCaseInsensitive(result, placeholder, value);

    return result;

}

/**
 * Generates the current TOTP and substitutes it (plus optional template
 * parameters) into `urlTemplate`.
 */
export function generateURL(urlTemplate:  string,
                            options:      GenerateTOTPOptions,
                            params:       TOTPURLTemplateParams = {}): TOTPURLResult {

    const totps = generateTOTPs(options);

    return {
        current:        processURLTemplate(urlTemplate, totps.current, params),
        remainingTime:  totps.remainingTime,
        endTime:        totps.endTime
    };

}
