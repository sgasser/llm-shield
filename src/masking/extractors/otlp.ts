/**
 * OTLP trace extractor
 *
 * Walks every attribute list in an ExportTraceServiceRequest (resource, scope,
 * span, event, link) and exposes string and bytes values, span and event
 * names and span status messages as text spans so the shared privacy pipeline
 * can mask them. Attribute keys are left alone. Paths are slash-separated
 * pointers into the plain-object shape produced by src/otlp/codec.ts and are
 * used to write masked text back.
 */

import type {
  OtlpAnyValue,
  OtlpAttributed,
  OtlpKeyValue,
  OtlpTraceRequest,
} from "../../otlp/codec";
import type { MaskedSpan, RequestExtractor, TextSpan } from "../types";

const UTF8 = new TextDecoder("utf-8", { fatal: true });

// Binary bytes larger than this (images, serialized messages) are not scanned:
// the detector would window a multi-MB base64 string into thousands of model
// runs, time out and fail the whole batch, and no secret is that large.
const MAX_BINARY_SCAN_BYTES = 4 * 1024;

// Bytes are scanned as the text they encode. Short bytes that aren't UTF-8 are
// scanned as their base64 form, which is how trace stores display them, so a
// base64-shaped secret sent as bytesValue is still caught.
// ponytail: a base64-shaped secret that happens to decode to valid UTF-8 is only
// scanned decoded; scan both forms if that ever shows up.
function bytesText(base64: unknown): string | undefined {
  if (typeof base64 !== "string") return undefined;
  const bytes = Buffer.from(base64, "base64");
  try {
    return UTF8.decode(bytes);
  } catch {
    return bytes.length <= MAX_BINARY_SCAN_BYTES ? base64 : undefined;
  }
}

function pushText(text: unknown, path: string, out: TextSpan[]): void {
  if (typeof text !== "string") return;
  out.push({ text, path, messageIndex: out.length, partIndex: 0, alwaysScan: true });
}

function collectValue(value: OtlpAnyValue | undefined, path: string, out: TextSpan[]): void {
  if (!value) return;
  pushText(value.stringValue, `${path}/stringValue`, out);
  pushText(bytesText(value.bytesValue), `${path}/bytesValue`, out);
  for (const [i, item] of (value.arrayValue?.values ?? []).entries()) {
    collectValue(item, `${path}/arrayValue/values/${i}`, out);
  }
  collectAttributes(value.kvlistValue?.values, `${path}/kvlistValue/values`, out);
}

function collectAttributes(
  attributes: OtlpKeyValue[] | undefined,
  path: string,
  out: TextSpan[],
): void {
  for (const [i, kv] of (attributes ?? []).entries()) {
    collectValue(kv.value, `${path}/${i}/value`, out);
  }
}

function collectAttributed(node: OtlpAttributed | undefined, path: string, out: TextSpan[]): void {
  collectAttributes(node?.attributes, `${path}/attributes`, out);
}

function setByPath(target: unknown, path: string, text: string): void {
  const segments = path.split("/").slice(1);
  let node = target as Record<string, unknown>;
  for (const segment of segments.slice(0, -1)) {
    node = node[segment] as Record<string, unknown>;
  }
  const field = segments[segments.length - 1];
  // Callers only pass spans that changed. Masked bytes are the masked text as UTF-8; for non-UTF-8
  // bytes that text is the base64 form, so the original binary is replaced by the masked base64 text.
  node[field] = field === "bytesValue" ? Buffer.from(text).toString("base64") : text;
}

export const otlpTraceExtractor: RequestExtractor<OtlpTraceRequest, unknown> = {
  extractTexts(request: OtlpTraceRequest): TextSpan[] {
    const out: TextSpan[] = [];
    for (const [r, resourceSpans] of (request.resourceSpans ?? []).entries()) {
      const rPath = `/resourceSpans/${r}`;
      collectAttributed(resourceSpans.resource, `${rPath}/resource`, out);
      for (const [s, scopeSpans] of (resourceSpans.scopeSpans ?? []).entries()) {
        const sPath = `${rPath}/scopeSpans/${s}`;
        collectAttributed(scopeSpans.scope, `${sPath}/scope`, out);
        for (const [k, span] of (scopeSpans.spans ?? []).entries()) {
          const kPath = `${sPath}/spans/${k}`;
          pushText(span.name, `${kPath}/name`, out);
          pushText(span.status?.message, `${kPath}/status/message`, out);
          collectAttributed(span, kPath, out);
          for (const [e, event] of (span.events ?? []).entries()) {
            pushText(event.name, `${kPath}/events/${e}/name`, out);
            collectAttributed(event, `${kPath}/events/${e}`, out);
          }
          for (const [l, link] of (span.links ?? []).entries()) {
            collectAttributed(link, `${kPath}/links/${l}`, out);
          }
        }
      }
    }
    return out;
  },

  applyMasked(request: OtlpTraceRequest, maskedSpans: MaskedSpan[]): OtlpTraceRequest {
    // The pipeline calls this with no spans in the common clean case; skip the deep copy.
    if (maskedSpans.length === 0) return request;
    const copy = structuredClone(request);
    for (const span of maskedSpans) {
      setByPath(copy, span.path, span.maskedText);
    }
    return copy;
  },

  // Telemetry is write-only: nothing comes back to restore.
  unmaskResponse(response: unknown): unknown {
    return response;
  },
};
