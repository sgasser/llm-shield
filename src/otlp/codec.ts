/**
 * OTLP/HTTP trace codec
 *
 * Decodes and re-encodes ExportTraceServiceRequest bodies in the two OTLP/HTTP
 * encodings (protobuf and JSON) into one plain-object shape so masking can
 * walk both the same way. Proto files are vendored from opentelemetry-proto
 * v1.9.0 under ./proto and bundled as text imports, so they survive
 * `bun build`; they are parsed once at first use.
 */

import protobuf from "protobufjs";
import traceServiceProto from "./proto/opentelemetry/proto/collector/trace/v1/trace_service.proto" with {
  type: "text",
};
import commonProto from "./proto/opentelemetry/proto/common/v1/common.proto" with { type: "text" };
import resourceProto from "./proto/opentelemetry/proto/resource/v1/resource.proto" with {
  type: "text",
};
import traceProto from "./proto/opentelemetry/proto/trace/v1/trace.proto" with { type: "text" };

export type OtlpEncoding = "protobuf" | "json";

export const OTLP_CONTENT_TYPES: Record<OtlpEncoding, string> = {
  protobuf: "application/x-protobuf",
  json: "application/json",
};

export interface OtlpAnyValue {
  stringValue?: string;
  boolValue?: boolean;
  intValue?: string | number;
  doubleValue?: number;
  bytesValue?: string;
  arrayValue?: { values?: OtlpAnyValue[] };
  kvlistValue?: { values?: OtlpKeyValue[] };
}

export interface OtlpKeyValue {
  key?: string;
  value?: OtlpAnyValue;
}

export interface OtlpAttributed {
  attributes?: OtlpKeyValue[];
  [field: string]: unknown;
}

export interface OtlpSpan extends OtlpAttributed {
  name?: string;
  status?: { code?: number; message?: string };
  events?: OtlpAttributed[];
  links?: OtlpAttributed[];
}

export interface OtlpScopeSpans {
  scope?: OtlpAttributed;
  spans?: OtlpSpan[];
  [field: string]: unknown;
}

export interface OtlpResourceSpans {
  resource?: OtlpAttributed;
  scopeSpans?: OtlpScopeSpans[];
  [field: string]: unknown;
}

export interface OtlpTraceRequest {
  resourceSpans?: OtlpResourceSpans[];
}

const REQUEST_TYPE = "opentelemetry.proto.collector.trace.v1.ExportTraceServiceRequest";

let requestType: protobuf.Type | undefined;

function loadRequestType(): protobuf.Type {
  if (!requestType) {
    const root = new protobuf.Root();
    // Dependency order: each file only references types parsed before it.
    for (const source of [commonProto, resourceProto, traceProto, traceServiceProto]) {
      protobuf.parse(source, root, { keepCase: false });
    }
    requestType = root.resolveAll().lookupType(REQUEST_TYPE);
  }
  return requestType;
}

// Keep 64-bit ints and bytes as strings so the object shape matches OTLP JSON
// and survives JSON.stringify without precision loss.
const TO_OBJECT_OPTIONS: protobuf.IConversionOptions = {
  longs: String,
  enums: Number,
  bytes: String,
  defaults: false,
};

export function encodingFromContentType(contentType: string | undefined): OtlpEncoding | undefined {
  const mediaType = contentType?.split(";")[0]?.trim().toLowerCase();
  if (mediaType === OTLP_CONTENT_TYPES.protobuf) return "protobuf";
  if (mediaType === OTLP_CONTENT_TYPES.json) return "json";
  return undefined;
}

const INTEGER = /^-?\d+$/;
const DOUBLE_TOKENS = new Set(["NaN", "Infinity", "-Infinity"]);
// proto3 JSON allows standard and URL-safe base64, with or without padding.
const BASE64 = /^[A-Za-z0-9+/_-]*={0,2}$/;

function isBase64(value: string): boolean {
  return BASE64.test(value) && value.replace(/=+$/, "").length % 4 !== 1;
}

function isValidScalar(value: unknown, field: protobuf.Field): boolean {
  if (field.resolvedType instanceof protobuf.Enum) {
    // OTLP JSON requires integer enums; names and numeric strings are invalid.
    return Number.isInteger(value);
  }
  if (field.type === "string") return typeof value === "string";
  // bytes is a base64 string in OTLP/JSON. The extractor scans bytesValue but not
  // ids, and anything that isn't base64 is text that would be forwarded unmasked.
  if (field.type === "bytes") return typeof value === "string" && isBase64(value);
  if (field.type === "bool") return typeof value === "boolean";
  if (field.type === "double" || field.type === "float") {
    return typeof value === "number" || (typeof value === "string" && DOUBLE_TOKENS.has(value));
  }
  // Integer types; proto3 JSON allows decimal strings for all of them.
  return Number.isInteger(value) || (typeof value === "string" && INTEGER.test(value));
}

// The original JSON is forwarded, so it must hold exactly what the extractor
// scans. protobufjs fromObject would coerce wrong types and ignore unknown
// keys, which let text through unscanned. Instead, walk the JSON along the
// schema: reject snake_case names (the extractor only knows lowerCamelCase)
// and wrongly typed values, and drop unknown fields like the protobuf path does.
function sanitizeMessage(node: unknown, type: protobuf.Type): void {
  if (typeof node !== "object" || node === null || Array.isArray(node)) {
    throw new Error(`OTLP/JSON ${type.name} must be an object`);
  }
  const object = node as Record<string, unknown>;
  for (const [key, value] of Object.entries(object)) {
    if (key.includes("_")) {
      throw new Error(`OTLP/JSON field names must be lowerCamelCase (got "${key}")`);
    }
    // hasOwn: keys like toString or valueOf would otherwise resolve to Object.prototype.
    const field = Object.hasOwn(type.fields, key) ? type.fields[key] : undefined;
    if (!field) {
      delete object[key];
      continue;
    }
    if (value === null) continue;
    if (field.repeated && !Array.isArray(value)) {
      throw new Error(`OTLP/JSON field "${key}" must be an array`);
    }
    for (const item of field.repeated ? (value as unknown[]) : [value]) {
      if (field.resolvedType instanceof protobuf.Type) sanitizeMessage(item, field.resolvedType);
      else if (!isValidScalar(item, field)) {
        throw new Error(`OTLP/JSON field "${key}" must be of type ${field.type}`);
      }
    }
  }
}

export function decodeTraceRequest(body: Uint8Array, encoding: OtlpEncoding): OtlpTraceRequest {
  const type = loadRequestType();
  if (encoding === "json") {
    const parsed: unknown = JSON.parse(new TextDecoder().decode(body));
    sanitizeMessage(parsed, type);
    return parsed as OtlpTraceRequest;
  }
  const message = type.decode(body);
  return type.toObject(message, TO_OBJECT_OPTIONS) as OtlpTraceRequest;
}

export function encodeTraceRequest(
  request: OtlpTraceRequest,
  encoding: OtlpEncoding,
): Uint8Array<ArrayBuffer> {
  if (encoding === "json") {
    return new TextEncoder().encode(JSON.stringify(request));
  }
  const type = loadRequestType();
  // Copy into a fresh Uint8Array so the result is Uint8Array<ArrayBuffer> and
  // usable as a fetch body under TypeScript 5.7+ typed-array generics.
  return new Uint8Array(type.encode(type.fromObject(request)).finish());
}
