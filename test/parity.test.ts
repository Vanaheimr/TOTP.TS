import { describe, expect, it } from "vitest";

import {
    DEFAULT_ALPHABET,
    DEFAULT_HASH_ALGORITHM,
    DEFAULT_TOTP_LENGTH,
    DEFAULT_VALIDITY_TIME,
    formatTOTPConfig,
    formatTOTPHeader,
    generateURL,
    parseTOTPConfig,
    parseTOTPHeader,
    processURLTemplate
} from "../src/index.js";

describe("Exported defaults", () => {

    it("exports canonical default constants", () => {
        expect(DEFAULT_VALIDITY_TIME).toBe(30);
        expect(DEFAULT_TOTP_LENGTH).toBe(12);
        expect(DEFAULT_ALPHABET).toBe("0123456789abcdefghijklmnopqrstuvwxyzABCDEFGHIJKLMNOPQRSTUVWXYZ");
        expect(DEFAULT_HASH_ALGORITHM).toBe("sha256");
    });

});

describe("TOTP request header (section 6)", () => {

    it("formats and parses raw and bound headers", () => {
        expect(formatTOTPHeader({ type: 0, value: "CN63y502maVh" })).toBe("0 CN63y502maVh");
        expect(formatTOTPHeader({ type: 1, value: "gAzxPfYtmRgd" })).toBe("1 gAzxPfYtmRgd");
        expect(parseTOTPHeader("0 CN63y502maVh")).toEqual({ type: 0, value: "CN63y502maVh" });
        expect(parseTOTPHeader(" \t1 gAzxPfYtmRgd\t ")).toEqual({ type: 1, value: "gAzxPfYtmRgd" });
    });

    it("rejects malformed headers and invalid inputs", () => {
        for (const bad of ["", "0", "0 ", "2 CN63y502maVh", "0\tCN63y502maVh", "0  CN63y502maVh", "0 CN63 y502", "0 CN63ä", "\n0 CN63y502maVh"])
            expect(() => parseTOTPHeader(bad)).toThrow();

        expect(() => formatTOTPHeader({ type: 2 as 0, value: "CN63y502maVh" })).toThrow();
        expect(() => formatTOTPHeader({ type: 0, value: "" })).toThrow();
        expect(() => formatTOTPHeader({ type: 0, value: "CN63 y502" })).toThrow();
    });

});

describe("TOTPConfig JSON (Appendix B)", () => {

    it("round-trips full and minimal configs and handles legacy totpLength", () => {
        const full = {
            sharedSecret:      "secure!Charging!",
            validityTime:      60,
            length:            16,
            alphabet:          "ABCDEFGHIJKLMNOPQRSTUVWXYZ234567",
            tlsChannelBinding: true,
            hashAlgorithm:     "sha512" as const
        };
        const parsed = parseTOTPConfig(JSON.stringify(full));
        expect(parsed).toEqual(full);
        expect(formatTOTPConfig(parsed)).toEqual(full);

        const legacy = parseTOTPConfig({ sharedSecret: "secure!Charging!", totpLength: 8 });
        expect(legacy.length).toBe(8);

        expect(() => parseTOTPConfig({ sharedSecret: "secure!Charging!", length: 8, totpLength: 8 })).toThrow();
        expect(() => parseTOTPConfig({ sharedSecret: "\u0085secure!Charging!" })).toThrow();
    });

});

describe("URL templates", () => {

    it("substitutes placeholders case-insensitively", () => {
        const url = processURLTemplate(
            "https://qr.example.com/{chargingstationid}/{evse}/{totp}?v={version}&kw={maxPower}&cur={currency}",
            "CN63y502maVh",
            { chargingStationId: "CS1000", evseId: "1", version: "v1", maxPower: 22, currency: "EUR" }
        );
        expect(url).toBe("https://qr.example.com/CS1000/1/CN63y502maVh?v=v1&kw=22&cur=EUR");

        const generated = generateURL(
            "https://qr.example.com/{chargingstationid}/{TOTP}",
            { sharedSecret: "secure!Charging!", timestamp: 1716423785000 },
            { chargingStationId: "CS1000" }
        );
        expect(generated).toEqual({
            current:       "https://qr.example.com/CS1000/CN63y502maVh",
            remainingTime: 25,
            endTime:       1716423810
        });
    });

});
