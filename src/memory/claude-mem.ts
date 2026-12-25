/**
 * Opt-in, privacy-safe bridge to the local Claude-Mem worker (:37777).
 *
 * Disabled by default. Makes zero network calls on import or when disabled,
 * and enforces strict loopback, header, redaction, and project-isolation
 * invariants before any request is sent.
 */

import { createHash } from "node:crypto";
import { basename, resolve } from "node:path";
import type { ClaudeMemConfig } from "../config";

export const CLAUDE_MEM_USER_AGENT = "claude-mem-pasteguard/0.1.0";
export const DEFAULT_CLAUDE_MEM_WORKER_URL = "http://127.0.0.1:37777";
export const DEFAULT_CLAUDE_MEM_TIMEOUT_MS = 5000;
export const DEFAULT_CLAUDE_MEM_MAX_BYTES = 2 * 1024 * 1024;

/**
 * Pinned MCP transport presets for users connecting external coding agents
 * directly to Claude-Mem.
 */
export const CLAUDE_MEM_MCP_PRESETS = {
  localStdio: {
    command: "npx",
    args: ["-y", "claude-mem@17.18.1", "mcp"] as const,
    requires: {
      node: "^20.19.0 || >=22.12.0",
      bun: ">=1.2.16",
    },
    setupCommand: "npx claude-mem install",
  },
  hostedHttp: {
    type: "http" as const,
    url: "https://cmem.ai/api/mcp",
    oauthRegisterUrl: "https://cmem.ai/oauth/register",
    auth: "oauth2-pkce-dcr" as const,
  },
} as const;

export class ClaudeMemError extends Error {
  constructor(message: string) {
    super(message);
    this.name = "ClaudeMemError";
  }
}

export class ClaudeMemValidationError extends ClaudeMemError {
  constructor(message: string) {
    super(message);
    this.name = "ClaudeMemValidationError";
  }
}

export interface ClaudeMemClientOptions {
  enabled?: boolean;
  workerUrl?: string;
  allowRemote?: boolean;
  allowSave?: boolean;
  project?: string;
  token?: string;
  timeoutMs?: number;
  maxResponseBytes?: number;
}

export interface ClaudeMemRecord {
  id?: number | string;
  project?: string;
  title?: string;
  text?: string;
  type?: string;
  obs_type?: string;
  [key: string]: unknown;
}

export interface ClaudeMemHealthResult {
  ok: boolean;
  offline: boolean;
  disabled?: boolean;
  status?: number;
  data?: Record<string, unknown>;
  error?: string;
}

export interface ClaudeMemSearchParams {
  query?: string;
  project?: string;
  obsType?: string;
  obs_type?: string;
  type?: "observations" | "sessions" | "prompts" | "all";
  limit?: number;
  offset?: number;
}

export interface ClaudeMemSemanticParams {
  query: string;
  project?: string;
  obsType?: string;
  obs_type?: string;
  type?: "observations" | "sessions" | "prompts" | "all";
  limit?: number;
  fallbackToSearch?: boolean;
}

export interface ClaudeMemSearchResult {
  ok: boolean;
  offline: boolean;
  disabled?: boolean;
  status?: number;
  fallbackUsed?: boolean;
  observations: ClaudeMemRecord[];
  sessions: ClaudeMemRecord[];
  prompts: ClaudeMemRecord[];
  results: ClaudeMemRecord[];
  error?: string;
}

export interface ClaudeMemTimelineParams {
  project?: string;
  anchor?: number | string;
  query?: string;
  depthBefore?: number;
  depthAfter?: number;
  limit?: number;
}

export interface ClaudeMemTimelineResult {
  ok: boolean;
  offline: boolean;
  disabled?: boolean;
  isError?: boolean;
  status?: number;
  ids: number[];
  items: ClaudeMemRecord[];
  error?: string;
}

export interface ClaudeMemBatchParams {
  ids: Array<number | string>;
  project?: string;
}

export interface ClaudeMemBatchResult {
  ok: boolean;
  offline: boolean;
  disabled?: boolean;
  status?: number;
  observations: ClaudeMemRecord[];
  error?: string;
}

export interface ClaudeMemSaveParams {
  text: string;
  project?: string;
  title?: string;
  metadata?: Record<string, unknown>;
  obsType?: string;
  allowSave?: boolean;
}

export interface ClaudeMemSaveResult {
  ok: boolean;
  offline: boolean;
  disabled?: boolean;
  saved: boolean;
  skipped?: boolean;
  status?: number;
  reason?: string;
  data?: Record<string, unknown>;
  error?: string;
}

export interface ClaudeMemRecallParams {
  query: string;
  project?: string;
  obsType?: string;
  limit?: number;
  depthBefore?: number;
  depthAfter?: number;
}

export interface ClaudeMemRecallResult {
  ok: boolean;
  offline: boolean;
  disabled?: boolean;
  search: ClaudeMemSearchResult;
  timeline?: ClaudeMemTimelineResult;
  observations: ClaudeMemRecord[];
  error?: string;
}

const LOOPBACK_IPV4_RE =
  /^127\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)\.(?:25[0-5]|2[0-4]\d|1\d\d|[1-9]?\d)$/;
const LOOPBACK_MAPPED_IPV6_RE = /^\[::ffff:7f[0-9a-f]{2}:[0-9a-f]{1,4}\]$/;
const CONTROL_CHARS_RE = /[\r\n\0]/;

// Bounded tag attributes (`[^<>]*`) guarantee linear-time tokenization on malformed prefixes.
const PRIVATE_TAG_TOKEN_RE = /<\/?private(?=$|[\s>/])[^<>]*>/gi;
const UNCLOSED_PRIVATE_OPEN_RE = /<private(?=$|[\s>/])[\s\S]*$/i;

const PEM_BLOCK_RE =
  /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*?-----END [A-Z0-9 ]*PRIVATE KEY-----/gi;
const UNCLOSED_PEM_BLOCK_RE = /-----BEGIN [A-Z0-9 ]*PRIVATE KEY-----[\s\S]*$/gi;
const BEARER_TOKEN_RE = /(?<![A-Za-z0-9])bearer\s+[A-Za-z0-9._~+/=-]{3,}(?![A-Za-z0-9])/gi;
const GITHUB_PAT_RE = /(?<![A-Za-z0-9])github_pat_[A-Za-z0-9_]{7,}[A-Za-z0-9](?![A-Za-z0-9])/g;
const GITHUB_CLASSIC_RE = /(?<![A-Za-z0-9])gh[pousr]_[A-Za-z0-9_]{7,}[A-Za-z0-9](?![A-Za-z0-9])/g;
const SK_DASH_KEY_RE =
  /(?<![A-Za-z0-9])sk-(?:proj-|ant-|live_|test_)?[A-Za-z0-9_-]{7,}[A-Za-z0-9](?![A-Za-z0-9])/g;
const SK_UNDERSCORE_KEY_RE =
  /(?<![A-Za-z0-9])sk_(?:live|test)_[A-Za-z0-9_-]{7,}[A-Za-z0-9](?![A-Za-z0-9])/g;
const GOOGLE_API_KEY_RE = /(?<![A-Za-z0-9])AIza[A-Za-z0-9_-]{7,}[A-Za-z0-9](?![A-Za-z0-9])/g;
const AWS_ACCESS_KEY_RE = /(?<![A-Za-z0-9])AKIA[0-9A-Z]{8,}(?![A-Za-z0-9])/g;
const SLACK_TOKEN_RE = /(?<![A-Za-z0-9])xox[bpas]-[A-Za-z0-9-]{5,}[A-Za-z0-9](?![A-Za-z0-9])/g;

const USER_PROMPT_HEADING_RE = /\bUser\s+Prompt\s*#\d+\b/gi;
const HASH_ID_RE = /(?<![A-Za-z0-9_])#(\d+)(?![A-Za-z0-9_])/g;
const EXPLICIT_OBS_ID_RE = /\b(?:obs(?:ervation)?_?id|id)\s*[:=]\s*(\d+)\b/gi;

const UNTRUSTED_CONFIG_KEYS = new Set([
  "workerUrl",
  "worker_url",
  "allowRemote",
  "allow_remote",
  "allowSave",
  "allow_save",
]);

/**
 * Checks whether a parsed URL hostname resolves to loopback.
 */
export function isLoopbackHostname(hostname: string): boolean {
  const lower = hostname.toLowerCase();
  if (lower === "localhost" || lower === "[::1]" || lower === "::1") {
    return true;
  }
  return LOOPBACK_IPV4_RE.test(lower) || LOOPBACK_MAPPED_IPV6_RE.test(lower);
}

/**
 * Validates and normalizes a Claude-Mem worker URL.
 * Rejects non-HTTP(S) schemes, embedded credentials, query/hash fragments,
 * control characters, and non-loopback hosts unless `allowRemote` is true.
 */
export function validateWorkerUrl(rawUrl: string, allowRemote = false): string {
  if (typeof rawUrl !== "string" || rawUrl.trim() === "") {
    throw new ClaudeMemValidationError("workerUrl must be a non-empty URL");
  }
  if (CONTROL_CHARS_RE.test(rawUrl)) {
    throw new ClaudeMemValidationError("workerUrl contains invalid control characters");
  }

  let parsed: URL;
  try {
    parsed = new URL(rawUrl);
  } catch {
    throw new ClaudeMemValidationError("workerUrl is not a valid URL");
  }

  if (parsed.protocol !== "http:" && parsed.protocol !== "https:") {
    throw new ClaudeMemValidationError("workerUrl must use http: or https:");
  }
  if (parsed.username !== "" || parsed.password !== "") {
    throw new ClaudeMemValidationError("workerUrl must not contain embedded userinfo credentials");
  }
  if (parsed.search !== "" || parsed.hash !== "") {
    throw new ClaudeMemValidationError("workerUrl must not contain a query string or hash");
  }
  if (!allowRemote && !isLoopbackHostname(parsed.hostname)) {
    throw new ClaudeMemValidationError(
      "workerUrl must target a loopback host (127.0.0.1, localhost, or ::1) unless allowRemote is enabled",
    );
  }

  const pathname = parsed.pathname.replace(/\/+$/, "");
  return `${parsed.origin}${pathname}`;
}

/**
 * Validates a project identifier, failing closed on empty or control-character inputs.
 */
export function validateProject(project: string | undefined): string {
  if (typeof project !== "string" || project.trim().length === 0) {
    throw new ClaudeMemValidationError("Claude-Mem project is required and cannot be empty");
  }
  if (CONTROL_CHARS_RE.test(project)) {
    throw new ClaudeMemValidationError("Claude-Mem project contains invalid control characters");
  }
  return project.trim();
}

/**
 * Validates an optional bearer/worker token against header injection.
 */
export function validateToken(token: string | undefined): string | undefined {
  if (token === undefined || token === "") {
    return undefined;
  }
  if (CONTROL_CHARS_RE.test(token)) {
    throw new ClaudeMemValidationError("Claude-Mem token contains invalid control characters");
  }
  if (token.trim().length === 0) {
    return undefined;
  }
  return token;
}

/**
 * Derives a collision-resistant project slug (`<basename>-<sha256_8>`) from a directory path.
 */
export function deriveProjectFromDir(dirPath: string): string {
  if (typeof dirPath !== "string" || dirPath.trim().length === 0) {
    throw new ClaudeMemValidationError("Directory path is required to derive a project slug");
  }
  if (CONTROL_CHARS_RE.test(dirPath)) {
    throw new ClaudeMemValidationError("Directory path contains invalid control characters");
  }
  const resolved = resolve(dirPath.trim());
  const rawBase = basename(resolved).replace(/[^A-Za-z0-9._-]+/g, "-");
  const base = rawBase.replace(/^-+|-+$/g, "") || "workspace";
  const hash8 = createHash("sha256").update(resolved).digest("hex").slice(0, 8);
  return `${base}-${hash8}`;
}

/**
 * Strips privileged override keys (`workerUrl`, `allowRemote`, `allowSave`) from
 * untrusted repo-local config layers.
 */
export function sanitizeUntrustedConfigLayer<T extends Record<string, unknown>>(
  layer: T,
  trusted: boolean,
): Partial<T> {
  if (trusted) {
    return { ...layer };
  }
  const sanitized: Record<string, unknown> = {};
  for (const [key, value] of Object.entries(layer)) {
    if (!UNTRUSTED_CONFIG_KEYS.has(key)) {
      sanitized[key] = value;
    }
  }
  return sanitized as Partial<T>;
}

/**
 * Iteratively strips `<private>...</private>` blocks (case-insensitive,
 * innermost-first) and stray `</private>` closers to a fixed point, then
 * truncates any remaining unclosed `<private...` prefix to EOF.
 */
export function stripPrivateTags(input: string): string {
  let current = input;

  while (true) {
    const prev = current;
    const openStack: number[] = [];
    const pairedRanges: Array<[number, number]> = [];
    const strayCloserRanges: Array<[number, number]> = [];

    for (const match of current.matchAll(PRIVATE_TAG_TOKEN_RE)) {
      const idx = match.index ?? 0;
      const token = match[0];
      if (token.startsWith("</")) {
        if (openStack.length > 0) {
          const openStart = openStack.pop()!;
          pairedRanges.push([openStart, idx + token.length]);
        } else {
          // Record stray closing tags so split/reconstructed openers such as
          // `<pri</private>vate>SECRET</private>` are normalized inside the loop.
          strayCloserRanges.push([idx, idx + token.length]);
        }
      } else {
        openStack.push(idx);
      }
    }

    // Remove matched pairs first so an inner pair inside a split opener does not
    // prematurely strip the outer closing tag; normalize stray closers once no
    // matched pairs remain in the current pass.
    const removeRanges = pairedRanges.length > 0 ? pairedRanges : strayCloserRanges;

    if (removeRanges.length > 0) {
      removeRanges.sort((a, b) => a[0] - b[0] || b[1] - a[1]);
      const merged: Array<[number, number]> = [];
      for (const [start, end] of removeRanges) {
        const last = merged[merged.length - 1];
        if (!last || start > last[1]) {
          merged.push([start, end]);
        } else if (end > last[1]) {
          last[1] = end;
        }
      }

      let out = "";
      let cursor = 0;
      for (const [start, end] of merged) {
        if (start > cursor) {
          out += current.slice(cursor, start);
        }
        cursor = end;
      }
      if (cursor < current.length) {
        out += current.slice(cursor);
      }
      current = out;
    }

    if (current === prev) {
      break;
    }
  }

  return current.replace(UNCLOSED_PRIVATE_OPEN_RE, "");
}

/**
 * Scrubs Bearer tokens, common API keys, and PEM private keys using
 * non-alphanumeric boundaries so Markdown-wrapped secrets are caught.
 */
export function scrubSecrets(input: string): string {
  return input
    .replace(PEM_BLOCK_RE, "[REDACTED]")
    .replace(UNCLOSED_PEM_BLOCK_RE, "[REDACTED]")
    .replace(BEARER_TOKEN_RE, "[REDACTED]")
    .replace(GITHUB_PAT_RE, "[REDACTED]")
    .replace(GITHUB_CLASSIC_RE, "[REDACTED]")
    .replace(SK_DASH_KEY_RE, "[REDACTED]")
    .replace(SK_UNDERSCORE_KEY_RE, "[REDACTED]")
    .replace(GOOGLE_API_KEY_RE, "[REDACTED]")
    .replace(AWS_ACCESS_KEY_RE, "[REDACTED]")
    .replace(SLACK_TOKEN_RE, "[REDACTED]");
}

/**
 * Applies `<private>` tag removal followed by secret scrubbing.
 */
export function redactText(input: string): string {
  return scrubSecrets(stripPrivateTags(input));
}

function redactValue(value: unknown, seen: WeakSet<object>): unknown {
  if (typeof value === "string") {
    return redactText(value);
  }
  if (Array.isArray(value)) {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    return value.map((item) => redactValue(item, seen));
  }
  if (value !== null && typeof value === "object") {
    if (seen.has(value)) {
      return "[Circular]";
    }
    seen.add(value);
    const out: Record<string, unknown> = {};
    for (const [k, v] of Object.entries(value)) {
      out[redactText(k)] = redactValue(v, seen);
    }
    return out;
  }
  return value;
}

/**
 * Recursively redacts `<private>` tags and secrets across metadata keys and values.
 */
export function redactMetadata(
  metadata: Record<string, unknown> | undefined,
): Record<string, unknown> | undefined {
  if (metadata === undefined) {
    return undefined;
  }
  return redactValue(metadata, new WeakSet()) as Record<string, unknown>;
}

function isPlainRecord(value: unknown): value is Record<string, unknown> {
  return value !== null && typeof value === "object" && !Array.isArray(value);
}

function filterRecordsByProject(items: unknown, expectedProject: string): ClaudeMemRecord[] {
  if (!Array.isArray(items)) {
    return [];
  }
  const filtered: ClaudeMemRecord[] = [];
  for (const item of items) {
    if (!isPlainRecord(item)) {
      continue;
    }
    if (typeof item.project === "string" && item.project.trim() !== "") {
      if (item.project !== expectedProject) {
        continue;
      }
    }
    filtered.push(item as ClaudeMemRecord);
  }
  return filtered;
}

function extractTextBlocks(payload: Record<string, unknown>): string[] {
  const texts: string[] = [];
  if (typeof payload.text === "string") {
    texts.push(payload.text);
  }
  if (typeof payload.markdown === "string") {
    texts.push(payload.markdown);
  }
  if (Array.isArray(payload.content)) {
    for (const block of payload.content) {
      if (isPlainRecord(block) && block.type === "text" && typeof block.text === "string") {
        texts.push(block.text);
      }
    }
  }
  return texts;
}

function toPositiveInt(value: unknown): number | null {
  if (typeof value === "number" && Number.isInteger(value) && value > 0) {
    return value;
  }
  if (typeof value === "string" && /^\d+$/.test(value.trim())) {
    const parsed = Number(value.trim());
    if (Number.isInteger(parsed) && parsed > 0) {
      return parsed;
    }
  }
  return null;
}

/**
 * Parses observation IDs and items from a `/api/timeline` JSON response while
 * refusing `isError: true` payloads and ignoring `User Prompt #<n>` headings.
 */
function parseTimelinePayload(
  data: unknown,
  expectedProject: string,
): { isError: boolean; ids: number[]; items: ClaudeMemRecord[]; error?: string } {
  if (!isPlainRecord(data)) {
    return { isError: false, ids: [], items: [] };
  }

  if (data.isError === true) {
    const texts = extractTextBlocks(data);
    const errorMsg =
      typeof data.error === "string" ? data.error : texts[0] || "Timeline query returned an error";
    return { isError: true, ids: [], items: [], error: errorMsg };
  }

  const rawList = Array.isArray(data.observations)
    ? data.observations
    : Array.isArray(data.items)
      ? data.items
      : Array.isArray(data.timeline)
        ? data.timeline
        : Array.isArray(data.entries)
          ? data.entries
          : [];

  const items = filterRecordsByProject(rawList, expectedProject);
  const idSet = new Set<number>();

  for (const item of items) {
    const itemType = typeof item.type === "string" ? item.type.toLowerCase() : "";
    const itemKind = typeof item.kind === "string" ? item.kind.toLowerCase() : "";
    if (itemType === "prompt" || itemType === "user_prompt" || itemKind === "user_prompt") {
      continue;
    }
    const candidate =
      toPositiveInt(item.id) ?? toPositiveInt(item.observation_id) ?? toPositiveInt(item.obs_id);
    if (candidate !== null) {
      idSet.add(candidate);
    }
  }

  for (const blockText of extractTextBlocks(data)) {
    const cleaned = blockText.replace(USER_PROMPT_HEADING_RE, " ");
    for (const match of cleaned.matchAll(HASH_ID_RE)) {
      const id = toPositiveInt(match[1]);
      if (id !== null) {
        idSet.add(id);
      }
    }
    for (const match of cleaned.matchAll(EXPLICIT_OBS_ID_RE)) {
      const id = toPositiveInt(match[1]);
      if (id !== null) {
        idSet.add(id);
      }
    }
  }

  return {
    isError: false,
    ids: [...idSet],
    items,
  };
}

interface HttpResult {
  ok: boolean;
  offline: boolean;
  status?: number;
  data?: unknown;
  error?: string;
}

/**
 * Opt-in HTTP client for the local Claude-Mem worker (`:37777`).
 */
export class ClaudeMemClient {
  readonly enabled: boolean;
  readonly workerUrl: string;
  readonly allowRemote: boolean;
  readonly allowSave: boolean;
  readonly project?: string;
  readonly timeoutMs: number;
  readonly maxResponseBytes: number;
  private readonly token?: string;

  constructor(options: ClaudeMemClientOptions = {}) {
    this.enabled = options.enabled ?? false;
    this.allowRemote = options.allowRemote ?? false;
    this.allowSave = options.allowSave ?? false;
    this.workerUrl = validateWorkerUrl(
      options.workerUrl ?? DEFAULT_CLAUDE_MEM_WORKER_URL,
      this.allowRemote,
    );
    this.token = validateToken(options.token);
    if (options.project !== undefined) {
      this.project = validateProject(options.project);
    }
    this.timeoutMs =
      options.timeoutMs !== undefined && options.timeoutMs > 0
        ? options.timeoutMs
        : DEFAULT_CLAUDE_MEM_TIMEOUT_MS;
    this.maxResponseBytes =
      options.maxResponseBytes !== undefined && options.maxResponseBytes > 0
        ? options.maxResponseBytes
        : DEFAULT_CLAUDE_MEM_MAX_BYTES;
  }

  private resolveProject(override?: string): string {
    if (override !== undefined) {
      return validateProject(override);
    }
    return validateProject(this.project);
  }

  private buildHeaders(method: "GET" | "POST", includeAuth: boolean): Record<string, string> {
    const headers: Record<string, string> = {
      Accept: "application/json",
      "User-Agent": CLAUDE_MEM_USER_AGENT,
    };
    if (method === "POST") {
      headers["Content-Type"] = "application/json";
    }
    if (includeAuth && this.token) {
      headers["X-Claude-Mem-Token"] = this.token;
      headers.Authorization = `Bearer ${this.token}`;
    }
    return headers;
  }

  private async readBoundedText(response: Response): Promise<{ text?: string; error?: string }> {
    const contentLengthHeader = response.headers.get("content-length");
    if (contentLengthHeader !== null) {
      const declaredLength = Number(contentLengthHeader);
      if (Number.isFinite(declaredLength) && declaredLength > this.maxResponseBytes) {
        await response.body?.cancel();
        return { error: `Response exceeded max size of ${this.maxResponseBytes} bytes` };
      }
    }

    if (!response.body) {
      return { text: "" };
    }

    const reader = response.body.getReader();
    const chunks: Uint8Array[] = [];
    let totalBytes = 0;

    try {
      while (true) {
        const { done, value } = await reader.read();
        if (done) {
          break;
        }
        if (value) {
          totalBytes += value.byteLength;
          if (totalBytes > this.maxResponseBytes) {
            await reader.cancel();
            return { error: `Response exceeded max size of ${this.maxResponseBytes} bytes` };
          }
          chunks.push(value);
        }
      }
    } catch {
      return { error: "Response stream read failed or truncated" };
    }

    const combined = new Uint8Array(totalBytes);
    let offset = 0;
    for (const chunk of chunks) {
      combined.set(chunk, offset);
      offset += chunk.byteLength;
    }

    return { text: new TextDecoder().decode(combined) };
  }

  private async requestJson(
    pathAndQuery: string,
    options: {
      method: "GET" | "POST";
      includeAuth: boolean;
      body?: Record<string, unknown>;
    },
  ): Promise<HttpResult> {
    const targetUrl = `${this.workerUrl}${pathAndQuery}`;
    const controller = new AbortController();
    const timer = setTimeout(() => controller.abort(), this.timeoutMs);

    try {
      const init: RequestInit & { proxy?: boolean } = {
        method: options.method,
        headers: this.buildHeaders(options.method, options.includeAuth),
        body: options.body ? JSON.stringify(options.body) : undefined,
        redirect: "manual",
        signal: controller.signal,
        // Disable env proxy routing so loopback worker calls stay strictly local.
        proxy: false,
      };

      const response = await fetch(targetUrl, init as RequestInit);

      if (response.type === "opaqueredirect" || (response.status >= 300 && response.status < 400)) {
        await response.body?.cancel();
        return {
          ok: false,
          offline: false,
          status: response.status,
          error: `HTTP redirect refused (status ${response.status})`,
        };
      }

      const bounded = await this.readBoundedText(response);
      if (bounded.error) {
        return {
          ok: false,
          offline: false,
          status: response.status,
          error: bounded.error,
        };
      }

      const rawText = (bounded.text ?? "").trim();
      let parsedData: unknown;
      if (rawText.length > 0) {
        try {
          parsedData = JSON.parse(rawText);
        } catch {
          return {
            ok: false,
            offline: false,
            status: response.status,
            error: `Invalid JSON response (status ${response.status})`,
          };
        }
      }

      if (!response.ok) {
        const msg =
          isPlainRecord(parsedData) && typeof parsedData.error === "string"
            ? parsedData.error
            : `Worker returned HTTP ${response.status}`;
        return {
          ok: false,
          offline: false,
          status: response.status,
          data: parsedData,
          error: msg,
        };
      }

      return {
        ok: true,
        offline: false,
        status: response.status,
        data: parsedData,
      };
    } catch (error) {
      const message =
        error instanceof Error && error.name === "AbortError"
          ? `Request timed out after ${this.timeoutMs}ms`
          : "Claude-Mem worker unreachable";
      return {
        ok: false,
        offline: true,
        error: message,
      };
    } finally {
      clearTimeout(timer);
    }
  }

  /**
   * Checks worker health via `GET /api/health` without sending auth headers.
   */
  async health(): Promise<ClaudeMemHealthResult> {
    if (!this.enabled) {
      return {
        ok: false,
        offline: true,
        disabled: true,
        error: "Claude-Mem integration is disabled",
      };
    }

    const res = await this.requestJson("/api/health", {
      method: "GET",
      includeAuth: false,
    });

    if (!res.ok) {
      return {
        ok: false,
        offline: res.offline,
        status: res.status,
        error: res.error,
      };
    }

    const data = isPlainRecord(res.data) ? res.data : undefined;
    return {
      ok: true,
      offline: false,
      status: res.status,
      data,
    };
  }

  /**
   * Searches Claude-Mem via `GET /api/search?format=json` with strict project isolation.
   */
  async search(params: ClaudeMemSearchParams = {}): Promise<ClaudeMemSearchResult> {
    if (!this.enabled) {
      return {
        ok: false,
        offline: true,
        disabled: true,
        observations: [],
        sessions: [],
        prompts: [],
        results: [],
        error: "Claude-Mem integration is disabled",
      };
    }

    const project = this.resolveProject(params.project);
    const searchParams = new URLSearchParams();
    searchParams.set("format", "json");
    searchParams.set("project", project);

    if (typeof params.query === "string" && params.query.trim().length > 0) {
      searchParams.set("query", params.query.trim());
    }
    const obsType = params.obsType ?? params.obs_type;
    if (typeof obsType === "string" && obsType.trim().length > 0) {
      searchParams.set("obs_type", obsType.trim());
    }
    if (typeof params.type === "string" && params.type.trim().length > 0) {
      searchParams.set("type", params.type.trim());
    }
    if (typeof params.limit === "number" && Number.isInteger(params.limit) && params.limit > 0) {
      searchParams.set("limit", String(params.limit));
    }
    if (
      typeof params.offset === "number" &&
      Number.isInteger(params.offset) &&
      params.offset >= 0
    ) {
      searchParams.set("offset", String(params.offset));
    }

    const res = await this.requestJson(`/api/search?${searchParams.toString()}`, {
      method: "GET",
      includeAuth: true,
    });

    if (!res.ok) {
      return {
        ok: false,
        offline: res.offline,
        status: res.status,
        observations: [],
        sessions: [],
        prompts: [],
        results: [],
        error: res.error,
      };
    }

    return this.normalizeSearchPayload(res.data, project, res.status, false);
  }

  private normalizeSearchPayload(
    data: unknown,
    project: string,
    status: number | undefined,
    fallbackUsed: boolean,
  ): ClaudeMemSearchResult {
    if (Array.isArray(data)) {
      const results = filterRecordsByProject(data, project);
      return {
        ok: true,
        offline: false,
        status,
        fallbackUsed,
        observations: results,
        sessions: [],
        prompts: [],
        results,
      };
    }

    if (!isPlainRecord(data)) {
      return {
        ok: true,
        offline: false,
        status,
        fallbackUsed,
        observations: [],
        sessions: [],
        prompts: [],
        results: [],
      };
    }

    if (data.isError === true) {
      return {
        ok: false,
        offline: false,
        status,
        fallbackUsed,
        observations: [],
        sessions: [],
        prompts: [],
        results: [],
        error: typeof data.error === "string" ? data.error : "Search returned an error",
      };
    }

    const observations = filterRecordsByProject(data.observations, project);
    const sessions = filterRecordsByProject(data.sessions, project);
    const prompts = filterRecordsByProject(data.prompts, project);
    const explicitResults = filterRecordsByProject(data.results, project);
    const results =
      explicitResults.length > 0 ? explicitResults : [...observations, ...sessions, ...prompts];

    return {
      ok: true,
      offline: false,
      status,
      fallbackUsed,
      observations,
      sessions,
      prompts,
      results,
    };
  }

  /**
   * Runs `POST /api/context/semantic` when `query.trim().length >= 3`,
   * falling back cleanly to `GET /api/search?format=json` or empty for shorter queries.
   */
  async semanticSearch(params: ClaudeMemSemanticParams): Promise<ClaudeMemSearchResult> {
    if (!this.enabled) {
      return {
        ok: false,
        offline: true,
        disabled: true,
        observations: [],
        sessions: [],
        prompts: [],
        results: [],
        error: "Claude-Mem integration is disabled",
      };
    }

    const project = this.resolveProject(params.project);
    const trimmedQuery = typeof params.query === "string" ? params.query.trim() : "";
    const allowFallback = params.fallbackToSearch !== false;

    if (trimmedQuery.length < 3) {
      if (trimmedQuery.length > 0 && allowFallback) {
        const fallback = await this.search({
          query: trimmedQuery,
          project,
          obsType: params.obsType ?? params.obs_type,
          type: params.type,
          limit: params.limit,
        });
        return { ...fallback, fallbackUsed: true };
      }
      return {
        ok: true,
        offline: false,
        fallbackUsed: false,
        observations: [],
        sessions: [],
        prompts: [],
        results: [],
      };
    }

    const body: Record<string, unknown> = {
      query: trimmedQuery,
      project,
    };
    const obsType = params.obsType ?? params.obs_type;
    if (typeof obsType === "string" && obsType.trim().length > 0) {
      body.obs_type = obsType.trim();
    }
    if (typeof params.type === "string" && params.type.trim().length > 0) {
      body.type = params.type.trim();
    }
    if (typeof params.limit === "number" && Number.isInteger(params.limit) && params.limit > 0) {
      body.limit = params.limit;
    }

    const res = await this.requestJson("/api/context/semantic", {
      method: "POST",
      includeAuth: true,
      body,
    });

    if (!res.ok) {
      const redirectOrSizeFailure =
        typeof res.status === "number" && res.status >= 300 && res.status < 400;
      if (
        !res.offline &&
        !redirectOrSizeFailure &&
        !res.error?.includes("max size") &&
        allowFallback
      ) {
        const fallback = await this.search({
          query: trimmedQuery,
          project,
          obsType,
          type: params.type,
          limit: params.limit,
        });
        return { ...fallback, fallbackUsed: true };
      }
      return {
        ok: false,
        offline: res.offline,
        status: res.status,
        fallbackUsed: false,
        observations: [],
        sessions: [],
        prompts: [],
        results: [],
        error: res.error,
      };
    }

    return this.normalizeSearchPayload(res.data, project, res.status, false);
  }

  /**
   * Fetches timeline context via `GET /api/timeline`, enforcing `anchor` XOR `query`,
   * `isError: true` rejection, and `User Prompt #<n>` heading exclusion.
   */
  async timeline(params: ClaudeMemTimelineParams): Promise<ClaudeMemTimelineResult> {
    if (!this.enabled) {
      return {
        ok: false,
        offline: true,
        disabled: true,
        ids: [],
        items: [],
        error: "Claude-Mem integration is disabled",
      };
    }

    const project = this.resolveProject(params.project);
    const hasAnchor =
      params.anchor !== undefined && params.anchor !== null && String(params.anchor).trim() !== "";
    const hasQuery = typeof params.query === "string" && params.query.trim().length > 0;

    if (hasAnchor === hasQuery) {
      throw new ClaudeMemValidationError(
        "Claude-Mem timeline requires exactly one of 'anchor' or 'query' (mutually exclusive)",
      );
    }

    const queryParams = new URLSearchParams();
    queryParams.set("project", project);
    if (hasAnchor) {
      queryParams.set("anchor", String(params.anchor).trim());
    } else if (hasQuery) {
      queryParams.set("query", params.query!.trim());
    }

    if (
      typeof params.depthBefore === "number" &&
      Number.isInteger(params.depthBefore) &&
      params.depthBefore >= 0
    ) {
      queryParams.set("depth_before", String(params.depthBefore));
    }
    if (
      typeof params.depthAfter === "number" &&
      Number.isInteger(params.depthAfter) &&
      params.depthAfter >= 0
    ) {
      queryParams.set("depth_after", String(params.depthAfter));
    }
    if (typeof params.limit === "number" && Number.isInteger(params.limit) && params.limit > 0) {
      queryParams.set("limit", String(params.limit));
    }

    const res = await this.requestJson(`/api/timeline?${queryParams.toString()}`, {
      method: "GET",
      includeAuth: true,
    });

    if (!res.ok) {
      return {
        ok: false,
        offline: res.offline,
        status: res.status,
        ids: [],
        items: [],
        error: res.error,
      };
    }

    const parsed = parseTimelinePayload(res.data, project);
    if (parsed.isError) {
      return {
        ok: false,
        offline: false,
        isError: true,
        status: res.status,
        ids: [],
        items: [],
        error: parsed.error,
      };
    }

    return {
      ok: true,
      offline: false,
      status: res.status,
      ids: parsed.ids,
      items: parsed.items,
    };
  }

  /**
   * Fetches full observation payloads via `POST /api/observations/batch` with
   * `countAccess: false` and handles both array and `{ observations }` shapes.
   */
  async getObservationsBatch(params: ClaudeMemBatchParams): Promise<ClaudeMemBatchResult> {
    if (!this.enabled) {
      return {
        ok: false,
        offline: true,
        disabled: true,
        observations: [],
        error: "Claude-Mem integration is disabled",
      };
    }

    const project = this.resolveProject(params.project);
    const ids = params.ids.filter(
      (id) =>
        (typeof id === "number" && Number.isInteger(id) && id > 0) ||
        (typeof id === "string" && id.trim().length > 0),
    );

    if (ids.length === 0) {
      return {
        ok: true,
        offline: false,
        observations: [],
      };
    }

    const res = await this.requestJson("/api/observations/batch", {
      method: "POST",
      includeAuth: true,
      body: {
        ids,
        countAccess: false,
        project,
      },
    });

    if (!res.ok) {
      return {
        ok: false,
        offline: res.offline,
        status: res.status,
        observations: [],
        error: res.error,
      };
    }

    if (Array.isArray(res.data)) {
      return {
        ok: true,
        offline: false,
        status: res.status,
        observations: filterRecordsByProject(res.data, project),
      };
    }

    if (isPlainRecord(res.data)) {
      if (res.data.isError === true) {
        return {
          ok: false,
          offline: false,
          status: res.status,
          observations: [],
          error: typeof res.data.error === "string" ? res.data.error : "Batch fetch error",
        };
      }
      return {
        ok: true,
        offline: false,
        status: res.status,
        observations: filterRecordsByProject(res.data.observations, project),
      };
    }

    return {
      ok: true,
      offline: false,
      status: res.status,
      observations: [],
    };
  }

  /**
   * Explicitly saves a memory via `POST /api/memory/save` only when `allowSave`
   * is enabled, after stripping `<private>` tags and scrubbing secrets across
   * `text`, `title`, and `metadata` recursively.
   */
  async saveMemory(params: ClaudeMemSaveParams): Promise<ClaudeMemSaveResult> {
    if (!this.enabled) {
      return {
        ok: false,
        offline: true,
        disabled: true,
        saved: false,
        skipped: true,
        error: "Claude-Mem integration is disabled",
      };
    }

    const project = this.resolveProject(params.project);
    if (!this.allowSave || params.allowSave === false) {
      return {
        ok: false,
        offline: false,
        saved: false,
        skipped: true,
        reason: "Saving to Claude-Mem is disabled (allowSave is false)",
      };
    }

    const redactedText = redactText(params.text ?? "");
    if (redactedText.trim().length === 0) {
      return {
        ok: true,
        offline: false,
        saved: false,
        skipped: true,
        reason: "Skipped saving empty content after privacy and secret redaction",
      };
    }

    const body: Record<string, unknown> = {
      text: redactedText,
      project,
    };

    if (params.title !== undefined) {
      const redactedTitle = redactText(params.title);
      if (redactedTitle.trim().length > 0) {
        body.title = redactedTitle;
      }
    }

    if (params.metadata !== undefined) {
      body.metadata = redactMetadata(params.metadata);
    }

    if (typeof params.obsType === "string" && params.obsType.trim().length > 0) {
      body.obs_type = params.obsType.trim();
    }

    const res = await this.requestJson("/api/memory/save", {
      method: "POST",
      includeAuth: true,
      body,
    });

    if (!res.ok) {
      return {
        ok: false,
        offline: res.offline,
        saved: false,
        status: res.status,
        error: res.error,
      };
    }

    const data = isPlainRecord(res.data) ? res.data : undefined;
    if (
      data &&
      (data.success === false || data.saved === false || data.ok === false || data.isError === true)
    ) {
      return {
        ok: false,
        offline: false,
        saved: false,
        status: res.status,
        data,
        error:
          typeof data.error === "string"
            ? data.error
            : typeof data.reason === "string"
              ? data.reason
              : "Worker declined memory save",
      };
    }

    return {
      ok: true,
      offline: false,
      saved: true,
      status: res.status,
      data,
    };
  }

  /**
   * Executes the 3-step progressive disclosure workflow:
   * search -> timeline -> batch observation fetch (`countAccess: false`).
   */
  async recall(params: ClaudeMemRecallParams): Promise<ClaudeMemRecallResult> {
    if (!this.enabled) {
      return {
        ok: false,
        offline: true,
        disabled: true,
        search: {
          ok: false,
          offline: true,
          disabled: true,
          observations: [],
          sessions: [],
          prompts: [],
          results: [],
          error: "Claude-Mem integration is disabled",
        },
        observations: [],
        error: "Claude-Mem integration is disabled",
      };
    }

    const project = this.resolveProject(params.project);
    const search = await this.semanticSearch({
      query: params.query,
      project,
      obsType: params.obsType,
      limit: params.limit,
    });

    if (!search.ok) {
      return {
        ok: false,
        offline: search.offline,
        search,
        observations: [],
        error: search.error,
      };
    }

    const firstAnchor = search.results
      .map((item) => toPositiveInt(item.id))
      .find((id): id is number => id !== null);

    let timelineResult: ClaudeMemTimelineResult | undefined;
    let batchIds: number[] = [];

    if (firstAnchor !== undefined) {
      timelineResult = await this.timeline({
        project,
        anchor: firstAnchor,
        depthBefore: params.depthBefore,
        depthAfter: params.depthAfter,
        limit: params.limit,
      });
      if (timelineResult.ok && timelineResult.ids.length > 0) {
        batchIds = timelineResult.ids;
      }
    }

    if (batchIds.length === 0) {
      batchIds = search.results
        .map((item) => toPositiveInt(item.id))
        .filter((id): id is number => id !== null);
    }

    if (batchIds.length === 0) {
      return {
        ok: true,
        offline: false,
        search,
        timeline: timelineResult,
        observations: [],
      };
    }

    const batch = await this.getObservationsBatch({
      ids: batchIds,
      project,
    });

    return {
      ok: batch.ok,
      offline: batch.offline,
      search,
      timeline: timelineResult,
      observations: batch.observations,
      error: batch.error,
    };
  }
}

/**
 * Constructs a `ClaudeMemClient` from PasteGuard's parsed `claude_mem` config.
 */
export function createClaudeMemClient(
  config: ClaudeMemConfig,
  overrides: Partial<ClaudeMemClientOptions> = {},
): ClaudeMemClient {
  return new ClaudeMemClient({
    enabled: config.enabled,
    workerUrl: config.worker_url,
    allowRemote: config.allow_remote,
    allowSave: config.allow_save,
    project: config.project,
    token: config.token,
    timeoutMs: config.timeout_ms,
    ...overrides,
  });
}
