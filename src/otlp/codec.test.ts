import { describe, expect, test } from "bun:test";
import {
  decodeTraceRequest,
  encodeTraceRequest,
  encodingFromContentType,
  type OtlpTraceRequest,
} from "./codec";

const fixtureBatch: OtlpTraceRequest = {
  resourceSpans: [
    {
      resource: { attributes: [{ key: "service.name", value: { stringValue: "agent" } }] },
      scopeSpans: [
        {
          scope: { name: "pydantic-ai" },
          spans: [
            {
              traceId: "ASNFZ4mrze8BI0VniavN7w==",
              spanId: "ASNFZ4mrze8=",
              name: "chat",
              kind: 3,
              startTimeUnixNano: "1700000000000000000",
              endTimeUnixNano: "1700000001000000000",
              attributes: [
                { key: "gen_ai.prompt", value: { stringValue: "Mail john@example.com" } },
                { key: "retries", value: { intValue: "7" } },
                { key: "cached", value: { boolValue: true } },
                {
                  key: "tags",
                  value: { arrayValue: { values: [{ stringValue: "a" }, { intValue: "7" }] } },
                },
              ],
              events: [
                {
                  name: "gen_ai.content.prompt",
                  timeUnixNano: "1700000000500000000",
                  attributes: [{ key: "body", value: { stringValue: "Hi Max Mustermann" } }],
                },
              ],
            },
          ],
        },
      ],
    },
  ],
};

describe("encodingFromContentType", () => {
  test("accepts protobuf and json, with or without parameters", () => {
    expect(encodingFromContentType("application/x-protobuf")).toBe("protobuf");
    expect(encodingFromContentType("application/json")).toBe("json");
    expect(encodingFromContentType("application/json; charset=utf-8")).toBe("json");
    expect(encodingFromContentType("Application/X-Protobuf")).toBe("protobuf");
  });

  test("rejects other content types", () => {
    expect(encodingFromContentType("text/plain")).toBeUndefined();
    expect(encodingFromContentType(undefined)).toBeUndefined();
  });
});

describe("protobuf codec", () => {
  test("round-trips a batch byte-for-byte and preserves ids and non-string values", () => {
    const bytes = encodeTraceRequest(fixtureBatch, "protobuf");
    const decoded = decodeTraceRequest(bytes, "protobuf");
    expect(decoded).toEqual(fixtureBatch);
    const again = encodeTraceRequest(decoded, "protobuf");
    expect(Buffer.compare(Buffer.from(bytes), Buffer.from(again))).toBe(0);
  });

  test("rejects garbage bytes", () => {
    expect(() => decodeTraceRequest(new Uint8Array([0xff, 0xff, 0xff]), "protobuf")).toThrow();
  });
});

describe("json codec", () => {
  test("round-trips a batch", () => {
    const bytes = encodeTraceRequest(fixtureBatch, "json");
    expect(new TextDecoder().decode(bytes)).toBe(JSON.stringify(fixtureBatch));
    expect(decodeTraceRequest(bytes, "json")).toEqual(fixtureBatch);
  });

  test("rejects snake_case field names but allows underscores in values", () => {
    const snake = new TextEncoder().encode('{"resource_spans":[]}');
    expect(() => decodeTraceRequest(snake, "json")).toThrow(/lowerCamelCase/);
    const ok = new TextEncoder().encode(
      '{"resourceSpans":[{"scopeSpans":[{"spans":[{"attributes":[{"key":"http_method","value":{"stringValue":"a_b"}}]}]}]}]}',
    );
    expect(() => decodeTraceRequest(ok, "json")).not.toThrow();
  });

  const withValue = (value: unknown) =>
    new TextEncoder().encode(
      JSON.stringify({
        resourceSpans: [{ scopeSpans: [{ spans: [{ attributes: [{ key: "a", value }] }] }] }],
      }),
    );

  test.each([
    ["stringValue", { stringValue: ["john@example.com"] }],
    ["boolValue", { boolValue: "john@example.com" }],
    ["intValue", { intValue: "john@example.com" }],
    ["intValue", { intValue: 1.5 }],
    ["doubleValue", { doubleValue: "john@example.com" }],
    ["bytesValue", { bytesValue: 42 }],
    ["bytesValue", { bytesValue: "john@example.com" }],
    ["bytesValue", { bytesValue: "not base64!" }],
  ])("rejects a wrongly typed %s, which would be forwarded unscanned", (field, value) => {
    expect(() => decodeTraceRequest(withValue(value), "json")).toThrow(field);
  });

  test("accepts base64 bytesValue, standard and URL-safe", () => {
    for (const bytesValue of ["", "YQ==", "YQ", "YWxpY2U=", "-_-_"]) {
      expect(() => decodeTraceRequest(withValue({ bytesValue }), "json")).not.toThrow();
    }
  });

  const withSpan = (span: Record<string, unknown>) =>
    new TextEncoder().encode(
      JSON.stringify({ resourceSpans: [{ scopeSpans: [{ spans: [span] }] }] }),
    );

  // OTLP/JSON requires integer enums (unlike proto3 JSON), so any string in an
  // enum field is text the extractor never scans.
  test.each([
    ["kind", { kind: "john@example.com" }],
    ["kind", { kind: "SPAN_KIND_CLIENT" }],
    ["kind", { kind: "3" }],
    ["kind", { kind: 1.5 }],
    ["code", { status: { code: "john@example.com" } }],
    ["code", { status: { code: "2" } }],
  ])("rejects a non-integer enum in %s, which would be forwarded unscanned", (field, span) => {
    expect(() => decodeTraceRequest(withSpan(span), "json")).toThrow(field);
  });

  test("accepts integer enums", () => {
    expect(() =>
      decodeTraceRequest(withSpan({ kind: 3, status: { code: 2, message: "ok" } }), "json"),
    ).not.toThrow();
  });

  test("rejects a wrongly typed span field", () => {
    const body = new TextEncoder().encode(
      '{"resourceSpans":[{"scopeSpans":[{"spans":[{"name":{"text":"john@example.com"}}]}]}]}',
    );
    expect(() => decodeTraceRequest(body, "json")).toThrow(/name/);
  });

  test("accepts proto3 JSON forms of numbers", () => {
    for (const value of [
      { intValue: "-42" },
      { intValue: 42 },
      { doubleValue: 1.5 },
      { doubleValue: "NaN" },
      { boolValue: false },
    ]) {
      expect(() => decodeTraceRequest(withValue(value), "json")).not.toThrow();
    }
  });

  test("drops unknown fields at every level, like the protobuf path", () => {
    const body = new TextEncoder().encode(
      JSON.stringify({
        extra: "john@example.com",
        valueOf: "4111111111111111",
        resourceSpans: [
          {
            scopeSpans: [
              {
                spans: [
                  {
                    name: "chat",
                    note: "john@example.com",
                    attributes: [
                      {
                        key: "a",
                        value: { stringValue: "x", note: "john@example.com", toString: "0123" },
                      },
                    ],
                  },
                ],
              },
            ],
          },
        ],
      }),
    );
    expect(decodeTraceRequest(body, "json")).toEqual({
      resourceSpans: [
        {
          scopeSpans: [
            { spans: [{ name: "chat", attributes: [{ key: "a", value: { stringValue: "x" } }] }] },
          ],
        },
      ],
    });
  });

  test("rejects a non-object body", () => {
    const bytes = new TextEncoder().encode("[1,2,3]");
    expect(() => decodeTraceRequest(bytes, "json")).toThrow();
  });
});
