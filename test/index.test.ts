// The example token values and rejection cases that used to be duplicated
// here live in the canonical conformance vectors now (test/vectors/, run by
// vectors.test.ts and shared with the C# TOTPGenerator in Vanaheimr Hermod
// via https://github.com/Vanaheimr/TOTPConformanceTests). This file
// keeps the structural properties of the frozen token format that hold for
// ALL inputs, beyond the pinned example values.

import { describe, expect, it } from "vitest";

import { generateTOTPs, tlsExporterMaterialOf, verifyTOTP, TLS_EXPORTER_LABEL, type TLSExporter } from "../src/index.js";

describe("Token format properties", () => {

  it("reads the hash as a ring buffer: a 64 character sha256 token repeats its first 32 characters verbatim", () => {
    expect(generateTOTPs("secure!Charging!", 30, 64, null, 1718611200000, "sha256").current)
      .toBe("akF3c7qY2uiuO4rpyU0SC0W8VFE6nvxz".repeat(2));
  });

  it("does not repeat a 64 character sha512 token, as its hash has 64 bytes", () => {
    const totp = generateTOTPs("secure!Charging!", 30, 64, null, 1718611200000, "sha512").current;
    expect(totp.slice(32)).not.toBe(totp.slice(0, 32));
  });

  it("wraps the previous slot to 2^64 - 1 within the first slot after the Unix epoch, like the unchecked UInt64 arithmetic in C#", () => {
    expect(generateTOTPs("secure!Charging!", 30, 12, null, 0)).toEqual({
      previous:       "SzcwtcR5qcY7",
      current:        "u5CoKdo5HUS1",
      next:           "tVGiyLys7Y1V",
      remainingTime:   30,
      endTime:         30
    });
  });

  it("defaults to HMAC-SHA256", () => {
    expect(generateTOTPs("secure!Charging!", null, null, null, 1718611200000).current)
      .toBe(generateTOTPs("secure!Charging!", null, null, null, 1718611200000, "sha256").current);
  });

  it("overlaps previous/current/next across adjacent slots", () => {
    const timestamp = 1718611200000;
    const next0     = generateTOTPs("secure!Charging!", null, null, null, timestamp).next;
    const current1  = generateTOTPs("secure!Charging!", null, null, null, timestamp + 30_000).current;
    const previous2 = generateTOTPs("secure!Charging!", null, null, null, timestamp + 60_000).previous;
    expect(current1).toBe(next0);
    expect(previous2).toBe(next0);
  });

});

describe("TLS channel binding", () => {

  const material = Uint8Array.from({ length: 32 }, (_, i) => i);

  it("treats empty exporter material as absent, not as an HMAC with an empty key", () => {
    expect(generateTOTPs({ sharedSecret: "secure!Charging!", timestamp: 1718611200000, tlsExporterMaterial: new Uint8Array(0) }))
      .toEqual(generateTOTPs({ sharedSecret: "secure!Charging!", timestamp: 1718611200000 }));
  });

  it("binds every token of the triple", () => {
    const raw   = generateTOTPs("secure!Charging!", null, null, null, 1718611200000);
    const bound = generateTOTPs("secure!Charging!", null, null, null, 1718611200000, null, material);
    expect(bound.previous).not.toBe(raw.previous);
    expect(bound.current). not.toBe(raw.current);
    expect(bound.next).    not.toBe(raw.next);
    expect(bound.remainingTime).toBe(raw.remainingTime);
  });

  it("rejects exporter material that is not a Uint8Array", () => {
    expect(() => generateTOTPs({ sharedSecret: "secure!Charging!", tlsExporterMaterial: "000102" as unknown as Uint8Array }))
      .toThrow("The TLS exporter material must be a Uint8Array!");
  });

  function fakeSocket(protocol: string | null): TLSExporter & { calls: [number, string][] } {
    const calls: [number, string][] = [];
    return {
      calls,
      getProtocol:          (): string | null => protocol,
      exportKeyingMaterial: (length, label): Uint8Array => { calls.push([length, label]); return new Uint8Array(length); }
    };
  }

  it("derives 32 bytes under the specified label, without a context", () => {
    const socket = fakeSocket("TLSv1.3");
    expect(tlsExporterMaterialOf(socket)).toHaveLength(32);
    expect(socket.calls).toEqual([[32, "EXPORTER-Time-Based-One-Time-Password-v1"]]);
    expect(TLS_EXPORTER_LABEL).toBe("EXPORTER-Time-Based-One-Time-Password-v1");
  });

  it("refuses to bind to anything but TLS v1.3", () => {
    for (const protocol of ["TLSv1.2", "TLSv1.1", null]) {
      const socket = fakeSocket(protocol);
      expect(() => tlsExporterMaterialOf(socket)).toThrow("TLS channel binding requires TLS v1.3");
      expect(socket.calls).toEqual([]);
    }
  });

});


describe("Verification", () => {

  const now    = 1716423785000;
  const slot   = 30_000;
  const config = { sharedSecret: "secure!Charging!", timestamp: now };
  const totpAt = (timestamp: number): string => generateTOTPs({ ...config, timestamp }).current;

  it("accepts the previous, the current and the next slot, and nothing beyond", () => {
    expect([-2, -1, 0, 1, 2].map(slots => verifyTOTP(totpAt(now + slots * slot), config)))
      .toEqual([false, true, true, true, false]);
  });

  it("counts the window in the slots of the configuration", () => {
    const slow = { ...config, validityTime: 60 };
    const old  = (seconds: number): string => generateTOTPs({ ...slow, timestamp: now - seconds * 1000 }).current;
    expect(verifyTOTP(old(60),  slow)).toBe(true);
    expect(verifyTOTP(old(120), slow)).toBe(false);
  });

  it("goes by the clock unless told the time", () => {
    const { sharedSecret } = config;
    expect(verifyTOTP(generateTOTPs(sharedSecret).current, { sharedSecret })).toBe(true);
    expect(verifyTOTP(totpAt(now),                         { sharedSecret })).toBe(false);
  });

  it("compares exactly: a single different character at any position is a wrong token", () => {
    const totp = totpAt(now);
    for (let i = 0; i < totp.length; i++)
      expect(verifyTOTP(totp.slice(0, i) + "-" + totp.slice(i + 1), config)).toBe(false);
  });

  it("takes no prefix, no extension, no other case and no whitespace", () => {
    const totp = totpAt(now);
    for (const wrong of ["", totp.slice(0, -1), totp + "A", totp + "\0", totp + totp, ` ${totp}`, `${totp}\n`, totp.toLowerCase()])
      expect(verifyTOTP(wrong, config)).toBe(false);
  });

  it("refuses what is no string, instead of throwing", () => {
    for (const wrong of [undefined, null, 12, [totpAt(now)]])
      expect(verifyTOTP(wrong as unknown as string, config)).toBe(false);
  });

  it("holds a token to the TLS session it is bound to", () => {
    const material = Uint8Array.from({ length: 32 }, (_, i) => i);
    const other    = material.map(byte => byte ^ 1);
    const raw      = totpAt(now);
    const bound    = generateTOTPs({ ...config, tlsExporterMaterial: material }).current;

    expect(verifyTOTP(bound, { ...config, tlsExporterMaterial: material })).toBe(true);
    expect(verifyTOTP(bound, { ...config, tlsExporterMaterial: other    })).toBe(false);
    expect(verifyTOTP(raw,   { ...config, tlsExporterMaterial: material })).toBe(false);
    expect(verifyTOTP(bound, config)).toBe(false);
  });

  it("never verifies a login configured for channel binding as raw", () => {
    const strict = { ...config, tlsChannelBinding: true };
    for (const tlsExporterMaterial of [undefined, null, new Uint8Array(0)])
      expect(verifyTOTP(totpAt(now), { ...strict, tlsExporterMaterial })).toBe(false);

    const tlsExporterMaterial = new Uint8Array(1);
    const bound               = generateTOTPs({ ...config, tlsExporterMaterial }).current;
    expect(verifyTOTP(bound, { ...strict, tlsExporterMaterial })).toBe(true);
  });

  it("throws on an invalid configuration, whatever the token", () => {
    expect(() => verifyTOTP("CN63y502maVh", { ...config, sharedSecret: "short" })).toThrow("at least 16 characters");
    expect(() => verifyTOTP("CN63y502maVh", { ...config, totpLength: 3 })).toThrow("between 4 and 255 characters");
    expect(() => verifyTOTP("CN63y502maVh", { ...config, sharedSecret: "short", tlsChannelBinding: true })).toThrow("at least 16 characters");
  });

});
