import { afterEach, beforeEach, describe, expect, mock, test } from "bun:test";
import { gzipSync } from "node:zlib";
import { Hono } from "hono";
import { decodeTraceRequest, encodeTraceRequest, type OtlpTraceRequest } from "../otlp/codec";
import type { PIIEntity } from "../pii/detect";

// Fake detector service: flags email addresses and the name "Max Mustermann".
// The real PIIDetector.analyzeRequest runs around it, scan_roles filter included.
const mockDetectPII = mock(async (text: string): Promise<PIIEntity[]> => {
  const entities: PIIEntity[] = [];
  for (const m of text.matchAll(/[\w.+-]+@[\w-]+\.[\w.]+/g)) {
    entities.push({
      entity_type: "EMAIL_ADDRESS",
      start: m.index,
      end: m.index + m[0].length,
      score: 0.99,
    });
  }
  for (const m of text.matchAll(/Max Mustermann/g)) {
    entities.push({
      entity_type: "PERSON",
      start: m.index,
      end: m.index + m[0].length,
      score: 0.95,
    });
  }
  return entities;
});
const mockLogRequest = mock(() => {});

const realDetect = await import("../pii/detect");
const detector = new realDetect.PIIDetector();
detector.detectPII = mockDetectPII;
mock.module("../pii/detect", () => ({ ...realDetect, getPIIDetector: () => detector }));

const realLogger = await import("../logging/logger");
mock.module("../logging/logger", () => ({ ...realLogger, logRequest: mockLogRequest }));

const { getConfig } = await import("../config");
const { otlpRoutes } = await import("./otlp");

const app = new Hono();
app.route("/otlp", otlpRoutes);

const config = getConfig();
const originalFetch = globalThis.fetch;
const originalTelemetry = structuredClone(config.telemetry);
const originalSecrets = structuredClone(config.secrets_detection);
const originalPII = structuredClone(config.pii_detection);
const FORWARD_URL = "http://collector.test/v1/traces";

interface CapturedForward {
  url: string;
  redirect: RequestRedirect | undefined;
  contentType: string | undefined;
  headers: Record<string, string>;
  body: Uint8Array;
}
let captured: CapturedForward | undefined;

function stubForward(status = 200, responseBody = "{}", responseType = "application/json") {
  globalThis.fetch = (async (target: string | URL | Request, init?: RequestInit) => {
    const headers = new Headers(init?.headers);
    const all: Record<string, string> = {};
    headers.forEach((value, key) => {
      all[key] = value;
    });
    captured = {
      url: String(target),
      redirect: init?.redirect,
      contentType: headers.get("content-type") ?? undefined,
      headers: all,
      body: new Uint8Array(init?.body as Uint8Array),
    };
    return new Response(responseBody, { status, headers: { "content-type": responseType } });
  }) as typeof fetch;
}

const batch: OtlpTraceRequest = {
  resourceSpans: [
    {
      resource: { attributes: [{ key: "service.name", value: { stringValue: "agent" } }] },
      scopeSpans: [
        {
          scope: { name: "sdk" },
          spans: [
            {
              traceId: "ASNFZ4mrze8BI0VniavN7w==",
              spanId: "ASNFZ4mrze8=",
              name: "chat",
              kind: 3,
              startTimeUnixNano: "1700000000000000000",
              endTimeUnixNano: "1700000001000000000",
              attributes: [
                {
                  key: "gen_ai.prompt",
                  value: { stringValue: "Mail john@example.com about Max Mustermann" },
                },
                { key: "empty", value: { stringValue: "" } },
              ],
              events: [
                {
                  name: "gen_ai.content.completion",
                  timeUnixNano: "1700000000500000000",
                  attributes: [
                    { key: "body", value: { stringValue: "Replied to john@example.com" } },
                  ],
                },
              ],
            },
            {
              traceId: "ASNFZ4mrze8BI0VniavN7w==",
              spanId: "ASNFZ4mrzfA=",
              name: "tool",
              kind: 1,
              startTimeUnixNano: "1700000000000000000",
              endTimeUnixNano: "1700000001000000000",
              attributes: [{ key: "args", value: { stringValue: "Max Mustermann" } }],
            },
          ],
        },
      ],
    },
  ],
};

const batchWithSecret: OtlpTraceRequest = structuredClone(batch);
batchWithSecret.resourceSpans![0].scopeSpans![0].spans![1].attributes = [
  {
    key: "args",
    value: { stringValue: "key sk-proj-abc123def456ghi789jkl012mno345pqr678stu901vwx" },
  },
];

const withAttribute = (value: unknown) => ({
  resourceSpans: [{ scopeSpans: [{ spans: [{ attributes: [{ key: "a", value }] }] }] }],
});

const withSpan = (span: Record<string, unknown>) => ({
  resourceSpans: [{ scopeSpans: [{ spans: [span] }] }],
});

function post(body: BodyInit, contentType: string, extraHeaders: Record<string, string> = {}) {
  return app.request("/otlp/v1/traces", {
    method: "POST",
    headers: { "content-type": contentType, ...extraHeaders },
    body,
  });
}

beforeEach(() => {
  captured = undefined;
  mockDetectPII.mockClear();
  mockLogRequest.mockClear();
  config.telemetry.otlp_forward = {
    url: FORWARD_URL,
    headers: { authorization: "Bearer t" },
    timeout_ms: 1000,
  };
  config.secrets_detection.enabled = true;
  config.secrets_detection.action = "block";
  config.secrets_detection.entities = ["API_KEY_SK"];
  stubForward();
});

afterEach(() => {
  globalThis.fetch = originalFetch;
  config.telemetry = structuredClone(originalTelemetry);
  config.secrets_detection = structuredClone(originalSecrets);
  config.pii_detection = structuredClone(originalPII);
});

describe("POST /otlp/v1/traces", () => {
  test("returns 404 when forwarding is not configured", async () => {
    delete config.telemetry.otlp_forward;
    const res = await post(JSON.stringify(batch), "application/json");
    expect(res.status).toBe(404);
    expect(captured).toBeUndefined();
  });

  test("returns 415 for unsupported content types", async () => {
    const res = await post("hello", "text/plain");
    expect(res.status).toBe(415);
  });

  test("masks a gzip-compressed body and forwards it uncompressed", async () => {
    const res = await post(
      gzipSync(encodeTraceRequest(batch, "protobuf")),
      "application/x-protobuf",
      {
        "content-encoding": "gzip",
      },
    );
    expect(res.status).toBe(200);
    const sent = decodeTraceRequest(captured!.body, "protobuf");
    expect(
      sent.resourceSpans?.[0].scopeSpans?.[0].spans?.[0].attributes?.[0].value?.stringValue,
    ).toBe("Mail [[EMAIL_ADDRESS_1]] about [[PERSON_1]]");
    expect(captured?.headers["content-encoding"]).toBeUndefined();
  });

  test("returns 413 for a gzip body that decompresses past the cap", async () => {
    const res = await post(gzipSync(Buffer.alloc(65 * 1024 * 1024)), "application/x-protobuf", {
      "content-encoding": "gzip",
    });
    expect(res.status).toBe(413);
    expect(captured).toBeUndefined();
  });

  test("returns 400 for a body that is not gzip despite its Content-Encoding", async () => {
    const res = await post(JSON.stringify(batch), "application/json", {
      "content-encoding": "gzip",
    });
    expect(res.status).toBe(400);
    expect(captured).toBeUndefined();
  });

  test("returns 415 for other content encodings", async () => {
    const res = await post(JSON.stringify(batch), "application/json", {
      "content-encoding": "br",
    });
    expect(res.status).toBe(415);
  });

  test("treats Content-Encoding identity as uncompressed", async () => {
    const res = await post(JSON.stringify(batch), "application/json", {
      "content-encoding": "identity",
    });
    expect(res.status).toBe(200);
  });

  test("returns 400 for snake_case OTLP/JSON instead of forwarding it unmasked", async () => {
    const snake = JSON.stringify({
      resource_spans: [
        {
          scope_spans: [
            {
              spans: [{ attributes: [{ key: "a", value: { string_value: "john@example.com" } }] }],
            },
          ],
        },
      ],
    });
    const res = await post(snake, "application/json");
    expect(res.status).toBe(400);
    expect(captured).toBeUndefined();
  });

  test("returns 400 for undecodable JSON", async () => {
    const res = await post("{not json", "application/json");
    expect(res.status).toBe(400);
  });

  test.each([
    ["an object instead of the resourceSpans array", { resourceSpans: {} }],
    ["a null resourceSpans entry", { resourceSpans: [null] }],
    [
      "an object instead of the attributes array",
      { resourceSpans: [{ resource: { attributes: {} } }] },
    ],
    ["a bare string instead of an AnyValue", withAttribute("john@example.com")],
    ["a string in boolValue", withAttribute({ boolValue: "john@example.com" })],
    ["a non-decimal string in intValue", withAttribute({ intValue: "john@example.com" })],
    ["a non-base64 bytesValue", withAttribute({ bytesValue: "john@example.com" })],
    ["a string in the span kind enum", withSpan({ kind: "john@example.com" })],
    ["a string in the status code enum", withSpan({ status: { code: "john@example.com" } })],
  ])("returns 400 for valid JSON with %s", async (_, body) => {
    const res = await post(JSON.stringify(body), "application/json");
    expect(res.status).toBe(400);
    expect(captured).toBeUndefined();
  });

  test("masks a JSON batch and forwards it with configured headers", async () => {
    const res = await post(JSON.stringify(batch), "application/json; charset=utf-8");
    expect(res.status).toBe(200);
    expect(captured?.url).toBe(FORWARD_URL);
    expect(captured?.contentType).toBe("application/json");
    expect(captured?.headers.authorization).toBe("Bearer t");

    const forwarded = new TextDecoder().decode(captured?.body);
    expect(forwarded).not.toContain("john@example.com");
    expect(forwarded).not.toContain("Max Mustermann");

    const sent = JSON.parse(forwarded) as OtlpTraceRequest;
    const spans = sent.resourceSpans?.[0].scopeSpans?.[0].spans ?? [];
    expect(spans[0].attributes?.[0].value?.stringValue).toBe(
      "Mail [[EMAIL_ADDRESS_1]] about [[PERSON_1]]",
    );
    expect(spans[0].attributes?.[1].value?.stringValue).toBe("");
    expect(spans[0].events?.[0].attributes?.[0].value?.stringValue).toBe(
      "Replied to [[EMAIL_ADDRESS_1]]",
    );
    expect(spans[1].attributes?.[0].value?.stringValue).toBe("[[PERSON_1]]");
    expect(spans[0].name).toBe("chat");
    expect(spans[0].events?.[0].name).toBe("gen_ai.content.completion");
    expect(res.headers.get("X-PasteGuard-PII-Detected")).toBe("true");
  });

  test("drops unknown JSON fields instead of forwarding their text unscanned", async () => {
    const withUnknown = structuredClone(batch) as OtlpTraceRequest & { extra?: string };
    withUnknown.extra = "Call Max Mustermann";
    const span = withUnknown.resourceSpans![0].scopeSpans![0].spans![0];
    span.note = "john@example.com";
    const res = await post(JSON.stringify(withUnknown), "application/json");
    expect(res.status).toBe(200);
    const forwarded = new TextDecoder().decode(captured?.body);
    expect(forwarded).not.toContain("john@example.com");
    expect(forwarded).not.toContain("Max Mustermann");
    expect(forwarded).not.toContain('"note"');
    expect(forwarded).toContain("Mail [[EMAIL_ADDRESS_1]] about [[PERSON_1]]");
  });

  test("masks a protobuf batch and forwards protobuf", async () => {
    const bytes = encodeTraceRequest(batch, "protobuf");
    const res = await post(bytes, "application/x-protobuf");
    expect(res.status).toBe(200);
    expect(captured?.contentType).toBe("application/x-protobuf");
    const sent = decodeTraceRequest(captured!.body, "protobuf");
    const spans = sent.resourceSpans?.[0].scopeSpans?.[0].spans ?? [];
    expect(spans[0].attributes?.[0].value?.stringValue).toBe(
      "Mail [[EMAIL_ADDRESS_1]] about [[PERSON_1]]",
    );
    expect(spans[0].traceId).toBe("ASNFZ4mrze8BI0VniavN7w==");
    expect(spans[0].startTimeUnixNano).toBe("1700000000000000000");
  });

  test("masks span names, event names and status messages", async () => {
    const res = await post(
      JSON.stringify(
        withSpan({
          name: "lookup john@example.com",
          status: { code: 2, message: "No account for Max Mustermann" },
          events: [{ name: "exception john@example.com" }],
        }),
      ),
      "application/json",
    );
    expect(res.status).toBe(200);
    const span = (JSON.parse(new TextDecoder().decode(captured?.body)) as OtlpTraceRequest)
      .resourceSpans?.[0].scopeSpans?.[0].spans?.[0];
    expect(span?.name).toBe("lookup [[EMAIL_ADDRESS_1]]");
    expect(span?.status).toEqual({ code: 2, message: "No account for [[PERSON_1]]" });
    expect(span?.events?.[0].name).toBe("exception [[EMAIL_ADDRESS_1]]");
  });

  test.each([
    ["a base64-shaped secret", "AKIAIOSFODNN7EXAMPLE"],
    ["a secret encoded as UTF-8 bytes", Buffer.from("key AKIAIOSFODNN7EXAMPLE").toString("base64")],
  ])("masks %s in a bytesValue attribute", async (_, bytesValue) => {
    config.secrets_detection.entities = ["API_KEY_AWS"];
    const bytes = encodeTraceRequest(withAttribute({ bytesValue }) as OtlpTraceRequest, "protobuf");
    const res = await post(bytes, "application/x-protobuf");
    expect(res.status).toBe(200);
    const sent = decodeTraceRequest(captured!.body, "protobuf");
    const value = sent.resourceSpans?.[0].scopeSpans?.[0].spans?.[0].attributes?.[0].value;
    expect(Buffer.from(value!.bytesValue!, "base64").toString()).toContain("[[API_KEY_AWS_1]]");
    expect(value?.bytesValue).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(res.headers.get("X-PasteGuard-Secrets-Masked")).toBe("true");
  });

  test("masks secrets per attribute even when the configured action is block", async () => {
    const res = await post(JSON.stringify(batchWithSecret), "application/json");
    expect(res.status).toBe(200);
    const forwarded = new TextDecoder().decode(captured?.body);
    expect(forwarded).not.toContain("sk-proj-abc123");
    expect(forwarded).toContain("[[API_KEY_SK_1]]");
    expect(res.headers.get("X-PasteGuard-Secrets-Masked")).toBe("true");
  });

  test("masks PII and secrets regardless of the chat scan_roles", async () => {
    config.pii_detection.scan_roles = ["system"];
    config.secrets_detection.scan_roles = ["system"];
    const res = await post(JSON.stringify(batchWithSecret), "application/json");
    expect(res.status).toBe(200);
    const forwarded = new TextDecoder().decode(captured?.body);
    expect(forwarded).not.toContain("john@example.com");
    expect(forwarded).not.toContain("sk-proj-abc123");
    expect(res.headers.get("X-PasteGuard-PII-Detected")).toBe("true");
    expect(res.headers.get("X-PasteGuard-Secrets-Masked")).toBe("true");
  });

  test("passes a non-2xx forward response through with its status and body", async () => {
    stubForward(401, '{"message":"unauthorized"}');
    const res = await post(JSON.stringify(batch), "application/json");
    expect(res.status).toBe(401);
    expect(await res.text()).toBe('{"message":"unauthorized"}');
  });

  test("returns 503 and forwards nothing when the detector fails", async () => {
    const originalConsoleError = console.error;
    console.error = mock(() => {}) as typeof console.error;
    mockDetectPII.mockImplementationOnce(() => Promise.reject(new Error("detector down")));
    try {
      const res = await post(JSON.stringify(batch), "application/json");
      expect(res.status).toBe(503);
      expect(captured).toBeUndefined();
    } finally {
      console.error = originalConsoleError;
    }
  });

  test("returns 502 when the forward target is unreachable", async () => {
    globalThis.fetch = (async () => {
      throw new Error("connect ECONNREFUSED");
    }) as unknown as typeof fetch;
    const res = await post(JSON.stringify(batch), "application/json");
    expect(res.status).toBe(502);
  });

  test("returns 502 when the forward target fails while sending the body", async () => {
    globalThis.fetch = (async () => {
      const response = new Response("{}");
      response.arrayBuffer = () => Promise.reject(new DOMException("timed out", "TimeoutError"));
      return response;
    }) as unknown as typeof fetch;
    const res = await post(JSON.stringify(batch), "application/json");
    expect(res.status).toBe(502);
    expect(mockLogRequest).toHaveBeenCalledTimes(1);
    const [entry] = mockLogRequest.mock.calls[0] as unknown as [{ statusCode: number }];
    expect(entry.statusCode).toBe(502);
  });

  test("forwards exactly the OTLP content type over a configured Content-Type", async () => {
    config.telemetry.otlp_forward!.headers = { "Content-Type": "text/plain" };
    const res = await post(JSON.stringify(batch), "application/json");
    expect(res.status).toBe(200);
    expect(captured?.contentType).toBe("application/json");
  });

  test("does not follow redirects from the forward target", async () => {
    stubForward(301, "");
    const res = await post(JSON.stringify(batch), "application/json");
    expect(captured?.redirect).toBe("manual");
    expect(res.status).toBe(301);
  });

  test("logs one dashboard entry per batch", async () => {
    await post(JSON.stringify(batch), "application/json");
    expect(mockLogRequest).toHaveBeenCalledTimes(1);
    const [entry] = mockLogRequest.mock.calls[0] as unknown as [
      { provider: string; model: string; piiDetected: boolean },
    ];
    expect(entry.provider).toBe("api");
    expect(entry.model).toBe("otlp/traces");
    expect(entry.piiDetected).toBe(true);
  });
});
