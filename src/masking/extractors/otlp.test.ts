import { describe, expect, test } from "bun:test";
import type { OtlpTraceRequest } from "../../otlp/codec";
import { otlpTraceExtractor } from "./otlp";

const batch: OtlpTraceRequest = {
  resourceSpans: [
    {
      resource: { attributes: [{ key: "service.name", value: { stringValue: "agent" } }] },
      scopeSpans: [
        {
          scope: { name: "sdk", attributes: [{ key: "scope.note", value: { stringValue: "s" } }] },
          spans: [
            {
              name: "chat john@example.com",
              attributes: [
                { key: "prompt", value: { stringValue: "Mail john@example.com" } },
                { key: "empty", value: { stringValue: "" } },
                { key: "count", value: { intValue: "3" } },
                { key: "blob", value: { bytesValue: Buffer.from("raw").toString("base64") } },
                {
                  key: "nested",
                  value: {
                    kvlistValue: {
                      values: [
                        {
                          key: "inner",
                          value: { arrayValue: { values: [{ stringValue: "deep" }] } },
                        },
                      ],
                    },
                  },
                },
              ],
              status: { code: 2, message: "failed" },
              events: [{ name: "e", attributes: [{ key: "body", value: { stringValue: "ev" } }] }],
              links: [{ attributes: [{ key: "why", value: { stringValue: "ln" } }] }],
            },
          ],
        },
      ],
    },
  ],
};

describe("otlpTraceExtractor.extractTexts", () => {
  test("collects names, status messages and every string and bytes value as always scanned", () => {
    const spans = otlpTraceExtractor.extractTexts(batch);
    expect(spans.map((s) => s.text)).toEqual([
      "agent",
      "s",
      "chat john@example.com",
      "failed",
      "Mail john@example.com",
      "",
      "raw",
      "deep",
      "e",
      "ev",
      "ln",
    ]);
    expect(spans.every((s) => s.alwaysScan)).toBe(true);
    expect(spans[3].path).toBe("/resourceSpans/0/scopeSpans/0/spans/0/status/message");
    expect(spans[4].path).toBe(
      "/resourceSpans/0/scopeSpans/0/spans/0/attributes/0/value/stringValue",
    );
    expect(spans[7].path).toBe(
      "/resourceSpans/0/scopeSpans/0/spans/0/attributes/4/value/kvlistValue/values/0/value/arrayValue/values/0/stringValue",
    );
  });

  test("scans bytes that aren't UTF-8 as their base64 form", () => {
    const binary = Buffer.from([0xff, 0xfe, 0x00]).toString("base64");
    const texts = otlpTraceExtractor
      .extractTexts({
        resourceSpans: [
          { resource: { attributes: [{ key: "b", value: { bytesValue: binary } }] } },
        ],
      })
      .map((s) => s.text);
    expect(texts).toEqual([binary]);
  });

  test("skips large binary bytes instead of sending them to the detector", () => {
    const blob = Buffer.alloc(5 * 1024, 0xff).toString("base64");
    const texts = otlpTraceExtractor
      .extractTexts({
        resourceSpans: [{ resource: { attributes: [{ key: "b", value: { bytesValue: blob } }] } }],
      })
      .map((s) => s.text);
    expect(texts).toEqual([]);
  });

  test("does not collect attribute keys or scope names", () => {
    const texts = otlpTraceExtractor.extractTexts(batch).map((s) => s.text);
    expect(texts).not.toContain("prompt");
    expect(texts).not.toContain("sdk");
  });
});

describe("otlpTraceExtractor.applyMasked", () => {
  test("writes masked text back by path without touching the input", () => {
    const spans = otlpTraceExtractor.extractTexts(batch);
    const masked = otlpTraceExtractor.applyMasked(batch, [
      { ...spans[2], maskedText: "chat [[EMAIL_ADDRESS_1]]" },
      { ...spans[4], maskedText: "Mail [[EMAIL_ADDRESS_1]]" },
      { ...spans[6], maskedText: "[[PERSON_1]]" },
      { ...spans[7], maskedText: "[[PERSON_1]]" },
    ]);
    const span = masked.resourceSpans?.[0].scopeSpans?.[0].spans?.[0];
    expect(span?.name).toBe("chat [[EMAIL_ADDRESS_1]]");
    expect(span?.attributes?.[0].value?.stringValue).toBe("Mail [[EMAIL_ADDRESS_1]]");
    expect(span?.attributes?.[3].value?.bytesValue).toBe(
      Buffer.from("[[PERSON_1]]").toString("base64"),
    );
    expect(
      span?.attributes?.[4].value?.kvlistValue?.values?.[0].value?.arrayValue?.values?.[0]
        .stringValue,
    ).toBe("[[PERSON_1]]");
    expect(span?.attributes?.[1].value?.stringValue).toBe("");
    expect(span?.attributes?.[2].value?.intValue).toBe("3");
    expect(
      batch.resourceSpans?.[0].scopeSpans?.[0].spans?.[0].attributes?.[0].value?.stringValue,
    ).toBe("Mail john@example.com");
  });

  test("unmaskResponse is the identity", () => {
    const response = { ok: true };
    expect(
      otlpTraceExtractor.unmaskResponse(response, {
        mapping: {},
        reverseMapping: {},
        counters: {},
      }),
    ).toBe(response);
  });
});
