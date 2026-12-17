import { zValidator } from "@hono/zod-validator";
import type { Context } from "hono";
import { Hono } from "hono";
import { proxy } from "hono/proxy";
import { z } from "zod";
import { getConfig } from "../config";
import { formatMaskedRequestForLog } from "../logging/log-content";
import { logRequest } from "../logging/logger";
import type { PlaceholderContext } from "../masking/context";
import {
  appendResponsesInstructions,
  type ResponsesRequest as CodexResponsesRequest,
  type ResponsesResponse as CodexResponsesResponse,
  responsesExtractor,
} from "../masking/extractors/responses";
import { addPlaceholderInstruction } from "../masking/placeholder-instruction";
import { restoreResponse } from "../masking/restorer";
import type { PIIDetectResult } from "../pii/request";
import {
  PrivacyPipelineDetectionError,
  type PrivacyPipelineResult,
  processPrivacyPipeline,
} from "../privacy/pipeline";
import { createResponsesUnmaskingStream } from "../protocols/responses/stream-transformer";
import { ProviderError } from "../providers/errors";
import { buildUpstreamHeaders, forwardClientHeaders } from "../providers/forwarded-headers";
import type { SecretsProcessResult } from "../secrets/request";
import {
  createLogData,
  errorFormats,
  handleProviderError,
  setBlockedHeaders,
  setResponseHeaders,
  setStreamingHeaders,
  toPIIHeaderData,
  toPIILogData,
  toSecretsHeaderData,
  toSecretsLogData,
} from "./utils";

export const codexRoutes = new Hono();

const CodexResponsesRequestSchema = z
  .object({
    model: z.string().optional(),
    instructions: z.string().optional(),
    input: z.unknown().optional(),
    stream: z.boolean().optional(),
  })
  .passthrough();

codexRoutes.post(
  "/responses",
  zValidator("json", CodexResponsesRequestSchema, (result, c) => {
    if (!result.success) {
      return c.json(
        errorFormats.openai.error(
          `Invalid request body: ${result.error.message}`,
          "invalid_request_error",
        ),
        400,
      );
    }
  }),
  async (c) => {
    const startTime = Date.now();
    const request = c.req.valid("json") as CodexResponsesRequest;
    const config = getConfig();

    let privacy: PrivacyPipelineResult<CodexResponsesRequest>;
    try {
      privacy = await processPrivacyPipeline(request, config, responsesExtractor);
    } catch (error) {
      if (error instanceof PrivacyPipelineDetectionError) {
        console.error("PII detection error:", error.cause ?? error);
        return respondDetectionError(c, error.request as CodexResponsesRequest, startTime);
      }
      throw error;
    }

    const { secretsResult, piiResult } = privacy;
    if (secretsResult.blocked) {
      return respondBlocked(c, request, secretsResult, startTime);
    }

    if (!piiResult) {
      throw new Error("PII detection result missing from privacy pipeline");
    }

    const shouldBlockRouteMode =
      config.mode === "route" &&
      (piiResult.hasPII ||
        (secretsResult.detection?.detected && config.secrets_detection.action === "route_local"));

    if (shouldBlockRouteMode) {
      return respondRouteModeBlocked(c, request, piiResult, secretsResult, startTime);
    }

    const upstreamRequest = addPlaceholderInstruction(
      privacy.request,
      appendResponsesInstructions,
      config.masking,
      { piiContext: privacy.piiMaskingContext, secretsContext: secretsResult.maskingContext },
    );

    return sendToCodex(c, request, {
      request: upstreamRequest,
      piiResult,
      piiMaskingContext: privacy.piiMaskingContext,
      secretsResult,
      startTime,
      headers: c.req.header(),
    });
  },
);

codexRoutes.all("/*", (c) => {
  const config = getConfig();
  const normalizedBaseUrl = config.providers.codex.base_url.replace(/\/$/, "");
  const path = c.req.path.replace(/^\/codex/, "");
  const query = c.req.url.includes("?") ? c.req.url.slice(c.req.url.indexOf("?")) : "";
  const headers = forwardClientHeaders(c.req.header());
  const host = c.req.header("host");
  headers.delete("X-Forwarded-Host");
  if (host) headers.set("X-Forwarded-Host", host);

  return proxy(`${normalizedBaseUrl}${path}${query}`, {
    ...c.req,
    headers,
  });
});

async function callCodex(
  request: CodexResponsesRequest,
  baseUrl: string,
  headers: Record<string, string>,
): Promise<Response> {
  const endpoint = `${baseUrl.replace(/\/$/, "")}/responses`;
  const timeoutMs = getConfig().server.request_timeout * 1000;
  const upstreamHeaders = buildUpstreamHeaders(headers);
  upstreamHeaders.set("X-Forwarded-Host", headers.host || "");

  const response = await fetch(endpoint, {
    method: "POST",
    headers: upstreamHeaders,
    body: JSON.stringify(request),
    signal: timeoutMs > 0 ? AbortSignal.timeout(timeoutMs) : undefined,
  });

  if (!response.ok) {
    throw new ProviderError(response.status, response.statusText, await response.text());
  }

  return response;
}

interface CodexOptions {
  request: CodexResponsesRequest;
  piiResult: PIIDetectResult;
  piiMaskingContext?: PlaceholderContext;
  secretsResult: SecretsProcessResult<CodexResponsesRequest>;
  startTime: number;
  headers: Record<string, string>;
}

function formatCodexForLog(request: CodexResponsesRequest): string | undefined {
  const config = getConfig();
  return formatMaskedRequestForLog(request, responsesExtractor, config);
}

function respondBlocked(
  c: Context,
  body: CodexResponsesRequest,
  secretsResult: SecretsProcessResult<CodexResponsesRequest>,
  startTime: number,
) {
  const secretTypes = secretsResult.blockedTypes ?? [];

  setBlockedHeaders(c, secretTypes);

  logRequest(
    createLogData({
      provider: "codex",
      model: body.model || "unknown",
      startTime,
      secrets: { detected: true, types: secretTypes, masked: false },
      statusCode: 400,
      errorMessage: secretsResult.blockedReason,
    }),
    c.req.header("User-Agent") || null,
  );

  return c.json(
    errorFormats.openai.error(
      `Request blocked: detected secret material (${secretTypes.join(",")}). Remove secrets and retry.`,
      "invalid_request_error",
      "secrets_detected",
    ),
    400,
  );
}

function respondDetectionError(c: Context, body: CodexResponsesRequest, startTime: number) {
  logRequest(
    createLogData({
      provider: "codex",
      model: body.model || "unknown",
      startTime,
      statusCode: 503,
      errorMessage: "Detection service unavailable",
    }),
    c.req.header("User-Agent") || null,
  );

  return c.json(
    errorFormats.openai.error(
      "Detection service unavailable",
      "server_error",
      "service_unavailable",
    ),
    503,
  );
}

function respondRouteModeBlocked(
  c: Context,
  body: CodexResponsesRequest,
  piiResult: PIIDetectResult,
  secretsResult: SecretsProcessResult<CodexResponsesRequest>,
  startTime: number,
) {
  const message =
    "Codex route mode cannot route sensitive requests to a local provider. Use mask mode or remove sensitive data.";

  setResponseHeaders(
    c,
    "route",
    "codex",
    toPIIHeaderData(piiResult),
    toSecretsHeaderData(secretsResult),
  );

  logRequest(
    createLogData({
      provider: "codex",
      model: body.model || "unknown",
      startTime,
      pii: toPIILogData(piiResult),
      secrets: toSecretsLogData(secretsResult),
      statusCode: 400,
      errorMessage: message,
    }),
    c.req.header("User-Agent") || null,
  );

  return c.json(
    errorFormats.openai.error(message, "invalid_request_error", "route_mode_not_supported"),
    400,
  );
}

async function sendToCodex(c: Context, originalRequest: CodexResponsesRequest, opts: CodexOptions) {
  const config = getConfig();
  const { request, piiResult, piiMaskingContext, secretsResult, startTime, headers } = opts;
  const maskedContent =
    piiResult.hasPII || secretsResult.masked ? formatCodexForLog(request) : undefined;

  setResponseHeaders(
    c,
    config.mode,
    "codex",
    toPIIHeaderData(piiResult),
    toSecretsHeaderData(secretsResult),
  );

  try {
    const response = await callCodex(request, config.providers.codex.base_url, headers);

    const contentType = response.headers.get("content-type") || "";
    if (contentType.includes("text/event-stream") || request.stream === true) {
      if (!response.body) {
        throw new Error("No response body for streaming request");
      }
      logCodexSuccess(c, originalRequest, startTime, piiResult, secretsResult, maskedContent);
      return respondStreaming(
        c,
        response.body,
        piiMaskingContext,
        secretsResult.maskingContext,
        config.masking,
      );
    }

    const responseBody = (await response.json()) as CodexResponsesResponse;
    logCodexSuccess(c, originalRequest, startTime, piiResult, secretsResult, maskedContent);

    return respondJson(
      c,
      responseBody,
      piiMaskingContext,
      secretsResult.maskingContext,
      config.masking,
    );
  } catch (error) {
    return handleProviderError(
      c,
      error,
      {
        provider: "codex",
        model: originalRequest.model || "unknown",
        startTime,
        pii: toPIILogData(piiResult),
        secrets: toSecretsLogData(secretsResult),
        maskedContent,
        userAgent: c.req.header("User-Agent") || null,
      },
      (msg) => errorFormats.openai.error(msg, "server_error", "upstream_error"),
    );
  }
}

function logCodexSuccess(
  c: Context,
  originalRequest: CodexResponsesRequest,
  startTime: number,
  piiResult: PIIDetectResult,
  secretsResult: SecretsProcessResult<CodexResponsesRequest>,
  maskedContent?: string,
) {
  logRequest(
    createLogData({
      provider: "codex",
      model: originalRequest.model || "unknown",
      startTime,
      pii: toPIILogData(piiResult),
      secrets: toSecretsLogData(secretsResult),
      maskedContent,
      statusCode: 200,
    }),
    c.req.header("User-Agent") || null,
  );
}

function respondStreaming(
  c: Context,
  stream: ReadableStream<Uint8Array>,
  piiContext?: PlaceholderContext,
  secretsContext?: PlaceholderContext,
  maskingConfig = getConfig().masking,
) {
  setStreamingHeaders(c);

  if (piiContext || secretsContext) {
    return c.body(
      createResponsesUnmaskingStream(stream, piiContext, maskingConfig, secretsContext),
    );
  }

  return c.body(stream);
}

function respondJson(
  c: Context,
  response: CodexResponsesResponse,
  piiContext?: PlaceholderContext,
  secretsContext?: PlaceholderContext,
  maskingConfig = getConfig().masking,
) {
  const result = restoreResponse(response, responsesExtractor, maskingConfig, {
    piiContext,
    secretsContext,
  });

  return c.json(result);
}
