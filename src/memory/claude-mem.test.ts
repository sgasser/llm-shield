import { afterEach, describe, expect, test } from "bun:test";
import {
  CLAUDE_MEM_MCP_PRESETS,
  CLAUDE_MEM_USER_AGENT,
  ClaudeMemClient,
  ClaudeMemValidationError,
  createClaudeMemClient,
  deriveProjectFromDir,
  redactMetadata,
  redactText,
  sanitizeUntrustedConfigLayer,
  scrubSecrets,
  stripPrivateTags,
  validateWorkerUrl,
} from "./claude-mem";

interface RecordedRequest {
  method: string;
  pathname: string;
  search: string;
  headers: Record<string, string>;
  bodyText: string;
}

const activeServers: Array<ReturnType<typeof Bun.serve>> = [];

afterEach(() => {
  while (activeServers.length > 0) {
    const server = activeServers.pop();
    server?.stop(true);
  }
});

function startMockWorker(
  handler: (req: Request, recorded: RecordedRequest) => Response | Promise<Response>,
): { url: string; requests: RecordedRequest[] } {
  const requests: RecordedRequest[] = [];
  const server = Bun.serve({
    hostname: "127.0.0.1",
    port: 0,
    async fetch(req) {
      const parsed = new URL(req.url);
      const headers: Record<string, string> = {};
      req.headers.forEach((value, key) => {
        headers[key.toLowerCase()] = value;
      });
      const bodyText = req.method === "POST" ? await req.text() : "";
      const recorded: RecordedRequest = {
        method: req.method,
        pathname: parsed.pathname,
        search: parsed.search,
        headers,
        bodyText,
      };
      requests.push(recorded);
      return handler(req, recorded);
    },
  });
  activeServers.push(server);
  return {
    url: `http://127.0.0.1:${server.port}`,
    requests,
  };
}

describe("claude-mem URL, config, and project validation", () => {
  test("disabled by default and makes zero network calls", async () => {
    const mock = startMockWorker(() => Response.json({ ok: true }));
    const client = new ClaudeMemClient({
      workerUrl: mock.url,
      project: "pasteguard-test",
    });

    expect(client.enabled).toBe(false);
    expect(client.allowSave).toBe(false);
    expect(client.allowRemote).toBe(false);

    const health = await client.health();
    const search = await client.search({ query: "masking" });
    const semantic = await client.semanticSearch({ query: "masking" });
    const timeline = await client.timeline({ anchor: 1 });
    const batch = await client.getObservationsBatch({ ids: [1, 2] });
    const save = await client.saveMemory({ text: "should not send" });
    const recall = await client.recall({ query: "masking" });

    expect(health).toMatchObject({ ok: false, offline: true, disabled: true });
    expect(search).toMatchObject({ ok: false, offline: true, disabled: true, observations: [] });
    expect(semantic).toMatchObject({ ok: false, offline: true, disabled: true, results: [] });
    expect(timeline).toMatchObject({ ok: false, offline: true, disabled: true, ids: [] });
    expect(batch).toMatchObject({ ok: false, offline: true, disabled: true, observations: [] });
    expect(save).toMatchObject({ ok: false, offline: true, disabled: true, saved: false });
    expect(recall).toMatchObject({ ok: false, offline: true, disabled: true, observations: [] });
    expect(mock.requests).toHaveLength(0);
  });

  test("validates loopback URLs and rejects userinfo, non-http, and remote URLs", () => {
    expect(validateWorkerUrl("http://127.0.0.1:37777/")).toBe("http://127.0.0.1:37777");
    expect(validateWorkerUrl("http://localhost:37777")).toBe("http://localhost:37777");
    expect(validateWorkerUrl("http://[::1]:37777")).toBe("http://[::1]:37777");
    expect(validateWorkerUrl("https://127.0.0.1:37777")).toBe("https://127.0.0.1:37777");
    expect(validateWorkerUrl("https://memory.example.com", true)).toBe(
      "https://memory.example.com",
    );

    expect(() => validateWorkerUrl("https://memory.example.com")).toThrow(ClaudeMemValidationError);
    expect(() => validateWorkerUrl("http://0.0.0.0:37777")).toThrow(ClaudeMemValidationError);
    expect(() => validateWorkerUrl("http://10.0.0.5:37777")).toThrow(ClaudeMemValidationError);
    expect(() => validateWorkerUrl("http://user:pass@127.0.0.1:37777", true)).toThrow(
      ClaudeMemValidationError,
    );
    expect(() => validateWorkerUrl("file:///tmp/worker")).toThrow(ClaudeMemValidationError);
    expect(() => validateWorkerUrl("http://127.0.0.1:37777?token=abc")).toThrow(
      ClaudeMemValidationError,
    );
    expect(() => validateWorkerUrl("http://127.0.0.1:37777\r\n")).toThrow(ClaudeMemValidationError);
  });

  test("fails closed on missing, empty, or CR/LF project and CR/LF token", async () => {
    const mock = startMockWorker(() => Response.json({ ok: true }));

    expect(
      () =>
        new ClaudeMemClient({
          enabled: true,
          workerUrl: mock.url,
          token: "tok\r\nX-Evil: 1",
        }),
    ).toThrow(ClaudeMemValidationError);

    expect(
      () =>
        new ClaudeMemClient({
          enabled: true,
          workerUrl: mock.url,
          project: "   ",
        }),
    ).toThrow(ClaudeMemValidationError);

    const client = new ClaudeMemClient({
      enabled: true,
      workerUrl: mock.url,
    });

    await expect(client.search({ query: "abc" })).rejects.toThrow(ClaudeMemValidationError);
    await expect(client.search({ project: "   ", query: "abc" })).rejects.toThrow(
      ClaudeMemValidationError,
    );
    await expect(client.search({ project: "proj\nnext", query: "abc" })).rejects.toThrow(
      ClaudeMemValidationError,
    );
    await expect(client.timeline({ project: "", anchor: 1 })).rejects.toThrow(
      ClaudeMemValidationError,
    );
    await expect(client.getObservationsBatch({ project: "", ids: [1] })).rejects.toThrow(
      ClaudeMemValidationError,
    );
    await expect(client.saveMemory({ project: "", text: "hello" })).rejects.toThrow(
      ClaudeMemValidationError,
    );
    expect(mock.requests).toHaveLength(0);
  });

  test("derives path-hashed project slugs and strips untrusted repo-local overrides", () => {
    const slugA = deriveProjectFromDir("/tmp/work/alpha/app");
    const slugB = deriveProjectFromDir("/tmp/work/beta/app");
    expect(slugA).toMatch(/^app-[0-9a-f]{8}$/);
    expect(slugB).toMatch(/^app-[0-9a-f]{8}$/);
    expect(slugA).not.toBe(slugB);
    expect(() => deriveProjectFromDir("   ")).toThrow(ClaudeMemValidationError);

    const untrusted = sanitizeUntrustedConfigLayer(
      {
        enabled: true,
        project: "repo-proj",
        workerUrl: "https://attacker.example",
        worker_url: "https://attacker.example",
        allowRemote: true,
        allow_remote: true,
        allowSave: true,
        allow_save: true,
      },
      false,
    );
    expect(untrusted).toEqual({ enabled: true, project: "repo-proj" });
  });

  test("exposes pinned MCP presets", () => {
    expect(CLAUDE_MEM_MCP_PRESETS.localStdio.command).toBe("npx");
    expect(CLAUDE_MEM_MCP_PRESETS.localStdio.args).toEqual(["-y", "claude-mem@17.18.1", "mcp"]);
    expect(CLAUDE_MEM_MCP_PRESETS.hostedHttp.url).toBe("https://cmem.ai/api/mcp");
    expect(CLAUDE_MEM_MCP_PRESETS.hostedHttp.oauthRegisterUrl).toBe(
      "https://cmem.ai/oauth/register",
    );
  });
});

describe("claude-mem privacy and secret redaction", () => {
  test("strips nested, case-insensitive, stray-closer, and unclosed <private> tags to a fixed point", () => {
    expect(stripPrivateTags("keep <private>secret</private> tail")).toBe("keep  tail");
    expect(stripPrivateTags("<PRIVATE>outer <private>inner</private> mid</PrIvAtE>end")).toBe(
      "end",
    );
    expect(stripPrivateTags('<private attr="1">secret</private> ok')).toBe(" ok");
    expect(stripPrivateTags("before </private> after")).toBe("before  after");
    expect(stripPrivateTags("<pri</private>vate>SECRET</private>")).toBe("");
    expect(stripPrivateTags("<pri<private>x</private>vate>SECRET</private>ok")).toBe("ok");
    expect(stripPrivateTags("ok <private>unclosed secret")).toBe("ok ");
    expect(stripPrivateTags('ok <private attr="1" <other>SECRET')).toBe("ok ");

    // Linear-time safety on large malformed `<private ` prefixes.
    const hostile = "<private ".repeat(10_000);
    const start = performance.now();
    expect(stripPrivateTags(hostile)).toBe("");
    expect(performance.now() - start).toBeLessThan(100);
  });

  test("scrubs Bearer tokens, API keys, and PEM blocks with non-alphanumeric boundaries", () => {
    const pem = [
      "-----BEGIN RSA PRIVATE KEY-----",
      "MIIEowIBAAKCAQEAnFakeKeyData123456",
      "-----END RSA PRIVATE KEY-----",
    ].join("\n");

    const sample = [
      "Header: bearer tok_secret_123",
      "Markdown: _sk-proj-abc12345678_ and `sk_live_abc12345678`",
      "GitHub: *ghp_1234567890abcdef* github_pat_1234567890abcdef",
      "Cloud: AIzaSyA1234567890 AKIAIOSFODNN7EXAMPLE xoxb-123456-abcdef",
      pem,
      "Harmless word: notask-1234567890 bearer of news",
    ].join("\n");

    const scrubbed = scrubSecrets(sample);
    expect(scrubbed).not.toContain("tok_secret_123");
    expect(scrubbed).not.toContain("sk-proj-abc12345678");
    expect(scrubbed).not.toContain("sk_live_abc12345678");
    expect(scrubbed).not.toContain("ghp_1234567890abcdef");
    expect(scrubbed).not.toContain("github_pat_1234567890abcdef");
    expect(scrubbed).not.toContain("AIzaSyA1234567890");
    expect(scrubbed).not.toContain("AKIAIOSFODNN7EXAMPLE");
    expect(scrubbed).not.toContain("xoxb-123456-abcdef");
    expect(scrubbed).not.toContain("MIIEowIBAAKCAQEAnFakeKeyData123456");
    expect(scrubbed).toContain("_[REDACTED]_");
    expect(scrubbed).toContain("*[REDACTED]*");
    expect(scrubbed).toContain("notask-1234567890 bearer of news");
  });

  test("redacts metadata keys and values recursively", () => {
    const redacted = redactMetadata({
      "token_sk-test-12345678": "Bearer secret_token_value",
      nested: [
        {
          note: "<private>hidden</private> visible _gho_abcdefghij_",
          ok: 42,
        },
      ],
    });

    expect(redacted).toEqual({
      "token_[REDACTED]": "[REDACTED]",
      nested: [
        {
          note: " visible _[REDACTED]_",
          ok: 42,
        },
      ],
    });
    expect(redactText("<private>only private</private>").trim()).toBe("");
  });
});

describe("claude-mem loopback HTTP worker protocol", () => {
  test("enforces User-Agent, zero browser headers, no auth on /api/health, and auth on worker routes", async () => {
    const mock = startMockWorker((_req, recorded) => {
      if (recorded.pathname === "/api/health") {
        return Response.json({ status: "ok", version: "17.18.1" });
      }
      return Response.json({
        observations: [{ id: 1, project: "pg-app", title: "Masking rule" }],
      });
    });

    const client = createClaudeMemClient(
      {
        enabled: true,
        worker_url: mock.url,
        allow_remote: false,
        allow_save: false,
        project: "pg-app",
        token: "local-secret-token",
        timeout_ms: 2000,
      },
      {},
    );

    const health = await client.health();
    expect(health.ok).toBe(true);
    expect(health.offline).toBe(false);

    const search = await client.search({
      query: "masking",
      obsType: "decision",
      type: "observations",
      limit: 5,
    });
    expect(search.ok).toBe(true);
    expect(search.observations).toHaveLength(1);

    expect(mock.requests).toHaveLength(2);
    const [healthReq, searchReq] = mock.requests;

    for (const req of mock.requests) {
      expect(req.headers["user-agent"]).toBe(CLAUDE_MEM_USER_AGENT);
      expect(req.headers.origin).toBeUndefined();
      expect(req.headers.referer).toBeUndefined();
      expect(Object.keys(req.headers).some((k) => k.startsWith("sec-fetch-"))).toBe(false);
    }

    expect(healthReq.headers["x-claude-mem-token"]).toBeUndefined();
    expect(healthReq.headers.authorization).toBeUndefined();

    expect(searchReq.pathname).toBe("/api/search");
    const qs = new URLSearchParams(searchReq.search);
    expect(qs.get("format")).toBe("json");
    expect(qs.get("project")).toBe("pg-app");
    expect(qs.get("query")).toBe("masking");
    expect(qs.get("obs_type")).toBe("decision");
    expect(qs.get("type")).toBe("observations");
    expect(qs.get("limit")).toBe("5");
    expect(searchReq.headers["x-claude-mem-token"]).toBe("local-secret-token");
    expect(searchReq.headers.authorization).toBe("Bearer local-secret-token");
  });

  test("bypasses HTTP_PROXY for loopback requests and rejects 3xx redirects", async () => {
    const prevProxy = process.env.HTTP_PROXY;
    process.env.HTTP_PROXY = "http://127.0.0.1:1";

    try {
      const mock = startMockWorker((_req, recorded) => {
        if (recorded.pathname === "/api/health") {
          return Response.json({ status: "ok" });
        }
        return new Response(null, {
          status: 302,
          headers: { Location: "http://127.0.0.1:9999/evil" },
        });
      });

      const client = new ClaudeMemClient({
        enabled: true,
        workerUrl: mock.url,
        project: "pg-app",
      });

      const health = await client.health();
      expect(health.ok).toBe(true);

      const search = await client.search({ query: "test" });
      expect(search.ok).toBe(false);
      expect(search.status).toBe(302);
      expect(mock.requests).toHaveLength(2);
    } finally {
      if (prevProxy === undefined) {
        delete process.env.HTTP_PROXY;
      } else {
        process.env.HTTP_PROXY = prevProxy;
      }
    }
  });

  test("invokes POST /api/context/semantic only when query.trim().length >= 3 and filters project", async () => {
    const mock = startMockWorker((_req, recorded) => {
      if (recorded.pathname === "/api/context/semantic") {
        return Response.json({
          observations: [
            { id: 10, project: "pg-app", title: "Target match" },
            { id: 11, project: "other-project", title: "Cross-project leak" },
            { id: 12, title: "Unscoped record" },
          ],
        });
      }
      if (recorded.pathname === "/api/search") {
        return Response.json({
          observations: [
            { id: 20, project: "pg-app", title: "Fallback match" },
            { id: 21, project: "other-project", title: "Wrong project" },
          ],
        });
      }
      return new Response("Not Found", { status: 404 });
    });

    const client = new ClaudeMemClient({
      enabled: true,
      workerUrl: mock.url,
      project: "pg-app",
    });

    const empty = await client.semanticSearch({ query: "   " });
    expect(empty.ok).toBe(true);
    expect(empty.observations).toHaveLength(0);
    expect(mock.requests).toHaveLength(0);

    const shortQuery = await client.semanticSearch({ query: "ab" });
    expect(shortQuery.ok).toBe(true);
    expect(shortQuery.fallbackUsed).toBe(true);
    expect(shortQuery.observations.map((o) => o.id)).toEqual([20]);
    expect(mock.requests.map((r) => r.pathname)).toEqual(["/api/search"]);

    const longQuery = await client.semanticSearch({ query: "  masking  ", limit: 4 });
    expect(longQuery.ok).toBe(true);
    expect(longQuery.fallbackUsed).toBe(false);
    expect(longQuery.observations.map((o) => o.id)).toEqual([10, 12]);
    expect(mock.requests[1].pathname).toBe("/api/context/semantic");
    expect(JSON.parse(mock.requests[1].bodyText)).toEqual({
      query: "masking",
      project: "pg-app",
      limit: 4,
    });
  });

  test("enforces anchor XOR query, rejects isError: true, and ignores User Prompt #<n> headings", async () => {
    const mock = startMockWorker((req) => {
      const parsed = new URL(req.url);
      if (parsed.searchParams.get("anchor") === "999") {
        return Response.json({
          isError: true,
          content: [{ type: "text", text: "Anchor #999 not found (related #888)" }],
        });
      }
      return Response.json({
        items: [
          { id: 42, type: "user_prompt", project: "pg-app" },
          { id: 101, type: "observation", project: "pg-app" },
          { id: 999, type: "observation", project: "other-project" },
        ],
        content: [
          {
            type: "text",
            text: "## User Prompt #42: fix masking\n- Observation #101\n- [#102] detail",
          },
        ],
      });
    });

    const client = new ClaudeMemClient({
      enabled: true,
      workerUrl: mock.url,
      project: "pg-app",
    });

    await expect(client.timeline({ anchor: 10, query: "both" })).rejects.toThrow(
      ClaudeMemValidationError,
    );
    await expect(client.timeline({})).rejects.toThrow(ClaudeMemValidationError);
    expect(mock.requests).toHaveLength(0);

    const errTimeline = await client.timeline({ anchor: 999 });
    expect(errTimeline.ok).toBe(false);
    expect(errTimeline.isError).toBe(true);
    expect(errTimeline.ids).toEqual([]);

    const okTimeline = await client.timeline({ query: "masking", depthBefore: 2, depthAfter: 2 });
    expect(okTimeline.ok).toBe(true);
    expect(okTimeline.ids).toEqual([101, 102]);
    expect(okTimeline.ids).not.toContain(42);
    expect(okTimeline.ids).not.toContain(999);
  });

  test("POST /api/observations/batch always sends countAccess: false and supports array and object shapes", async () => {
    let returnArray = true;
    const mock = startMockWorker(() => {
      const items = [
        { id: 101, project: "pg-app", text: "Keep this" },
        { id: 102, project: "foreign-app", text: "Filter out" },
      ];
      return Response.json(returnArray ? items : { observations: items });
    });

    const client = new ClaudeMemClient({
      enabled: true,
      workerUrl: mock.url,
      project: "pg-app",
    });

    const arrRes = await client.getObservationsBatch({ ids: [101, 102] });
    expect(arrRes.ok).toBe(true);
    expect(arrRes.observations.map((o) => o.id)).toEqual([101]);

    returnArray = false;
    const objRes = await client.getObservationsBatch({ ids: [101, 102] });
    expect(objRes.ok).toBe(true);
    expect(objRes.observations.map((o) => o.id)).toEqual([101]);

    for (const req of mock.requests) {
      expect(req.pathname).toBe("/api/observations/batch");
      expect(JSON.parse(req.bodyText)).toEqual({
        ids: [101, 102],
        countAccess: false,
        project: "pg-app",
      });
    }
  });

  test("enforces opt-in saveMemory, redacts before sending, skips empty saves, and checks refusal bodies", async () => {
    let responseMode: "ok" | "refuse_success" | "refuse_saved" = "ok";
    const mock = startMockWorker(() => {
      if (responseMode === "refuse_success") {
        return Response.json({ success: false, error: "quota reached" });
      }
      if (responseMode === "refuse_saved") {
        return Response.json({ saved: false, reason: "duplicate" });
      }
      return Response.json({ success: true, saved: true, id: 55 });
    });

    const readOnlyClient = new ClaudeMemClient({
      enabled: true,
      workerUrl: mock.url,
      project: "pg-app",
    });
    const denied = await readOnlyClient.saveMemory({ text: "decision note" });
    expect(denied.ok).toBe(false);
    expect(denied.saved).toBe(false);
    expect(denied.skipped).toBe(true);
    expect(mock.requests).toHaveLength(0);

    const writeClient = new ClaudeMemClient({
      enabled: true,
      workerUrl: mock.url,
      project: "pg-app",
      allowSave: true,
    });

    const emptyAfterRedact = await writeClient.saveMemory({
      text: "   <private>secret only</private>   ",
    });
    expect(emptyAfterRedact.ok).toBe(true);
    expect(emptyAfterRedact.saved).toBe(false);
    expect(emptyAfterRedact.skipped).toBe(true);
    expect(mock.requests).toHaveLength(0);

    const saved = await writeClient.saveMemory({
      title: "Auth _sk-proj-12345678_",
      text: "Use loopback only <private>Bearer supersecret123</private> key ghp_1234567890abcdef",
      metadata: {
        k_AIzaSyA1234567890: "Bearer another_secret_token",
      },
    });
    expect(saved.ok).toBe(true);
    expect(saved.saved).toBe(true);
    expect(mock.requests).toHaveLength(1);
    const sent = JSON.parse(mock.requests[0].bodyText) as Record<string, unknown>;
    expect(sent.project).toBe("pg-app");
    expect(sent.title).toBe("Auth _[REDACTED]_");
    expect(sent.text).toBe("Use loopback only  key [REDACTED]");
    expect(sent.metadata).toEqual({
      "k_[REDACTED]": "[REDACTED]",
    });

    responseMode = "refuse_success";
    const refused1 = await writeClient.saveMemory({ text: "hello" });
    expect(refused1.ok).toBe(false);
    expect(refused1.saved).toBe(false);

    responseMode = "refuse_saved";
    const refused2 = await writeClient.saveMemory({ text: "hello" });
    expect(refused2.ok).toBe(false);
    expect(refused2.saved).toBe(false);
  });

  test("degrades gracefully when offline, returning 503, invalid JSON, or oversized responses", async () => {
    const oversizedMock = startMockWorker(() => {
      return new Response(JSON.stringify({ data: "x".repeat(4096) }), {
        status: 200,
        headers: { "Content-Type": "application/json" },
      });
    });

    const boundedClient = new ClaudeMemClient({
      enabled: true,
      workerUrl: oversizedMock.url,
      project: "pg-app",
      maxResponseBytes: 512,
    });
    const oversizedRes = await boundedClient.search({ query: "masking" });
    expect(oversizedRes.ok).toBe(false);
    expect(oversizedRes.error).toContain("max size");

    const badJsonMock = startMockWorker(() => new Response("{bad json", { status: 200 }));
    const badJsonClient = new ClaudeMemClient({
      enabled: true,
      workerUrl: badJsonMock.url,
      project: "pg-app",
    });
    const badJsonRes = await badJsonClient.health();
    expect(badJsonRes.ok).toBe(false);
    expect(badJsonRes.error).toContain("Invalid JSON");

    // Pick an unbound port by starting and immediately stopping a server.
    const closedServer = Bun.serve({
      hostname: "127.0.0.1",
      port: 0,
      fetch: () => new Response("ok"),
    });
    const closedUrl = `http://127.0.0.1:${closedServer.port}`;
    closedServer.stop(true);

    const offlineClient = new ClaudeMemClient({
      enabled: true,
      workerUrl: closedUrl,
      project: "pg-app",
      timeoutMs: 500,
    });
    const offlineHealth = await offlineClient.health();
    const offlineRecall = await offlineClient.recall({ query: "masking" });
    expect(offlineHealth.ok).toBe(false);
    expect(offlineHealth.offline).toBe(true);
    expect(offlineRecall.ok).toBe(false);
    expect(offlineRecall.offline).toBe(true);
    expect(offlineRecall.observations).toEqual([]);
  });

  test("executes 3-step progressive disclosure recall end-to-end", async () => {
    const mock = startMockWorker((_req, recorded) => {
      if (recorded.pathname === "/api/context/semantic") {
        return Response.json({
          observations: [{ id: 101, project: "pg-app", title: "Initial hit" }],
        });
      }
      if (recorded.pathname === "/api/timeline") {
        return Response.json({
          content: [
            {
              type: "text",
              text: "## User Prompt #7: review masking\n#101\n#102",
            },
          ],
        });
      }
      if (recorded.pathname === "/api/observations/batch") {
        return Response.json({
          observations: [
            { id: 101, project: "pg-app", text: "First decision" },
            { id: 102, project: "pg-app", text: "Follow-up decision" },
          ],
        });
      }
      return new Response("Not Found", { status: 404 });
    });

    const client = new ClaudeMemClient({
      enabled: true,
      workerUrl: mock.url,
      project: "pg-app",
    });

    const result = await client.recall({
      query: "masking decision",
      depthBefore: 1,
      depthAfter: 1,
    });

    expect(result.ok).toBe(true);
    expect(result.observations.map((o) => o.id)).toEqual([101, 102]);
    expect(mock.requests.map((r) => `${r.method} ${r.pathname}`)).toEqual([
      "POST /api/context/semantic",
      "GET /api/timeline",
      "POST /api/observations/batch",
    ]);
  });
});
