import { describe, expect, test } from "bun:test";
import { mkdtempSync, rmSync, writeFileSync } from "node:fs";
import { tmpdir } from "node:os";
import { join } from "node:path";
import { loadConfig } from "./config";

function writeConfig(contents: string): string {
  const dir = mkdtempSync(join(tmpdir(), "pasteguard-config-test-"));
  const path = join(dir, "config.yaml");
  writeFileSync(path, contents);
  return path;
}

function cleanupConfig(path: string): void {
  rmSync(path.replace(/\/config\.yaml$/, ""), { recursive: true, force: true });
}

describe("config", () => {
  test("applies nested defaults when configuration sections are omitted", () => {
    const path = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.server).toEqual({ port: 3000, host: "0.0.0.0", request_timeout: 600 });
      expect(config.providers).toEqual({
        openai: { base_url: "https://api.openai.com/v1" },
        anthropic: { base_url: "https://api.anthropic.com" },
        codex: { base_url: "https://chatgpt.com/backend-api/codex" },
      });
      expect(config.masking).toEqual({
        show_markers: false,
        marker_text: "[protected]",
        allowlist: [
          { pattern: "You are Claude Code, Anthropic's official CLI for Claude.", regex: false },
        ],
        denylist: [],
      });
      expect(config.logging).toEqual({
        driver: "sqlite",
        database: "./data/pasteguard.db",
        retention_days: 30,
        log_masked_content: true,
      });
      expect(config.dashboard).toEqual({ enabled: false });
      expect(config.secrets_detection).toMatchObject({
        enabled: true,
        action: "mask",
        max_scan_chars: 200000,
        log_detected_types: true,
        scan_roles: ["user", "tool", "function", "mcp"],
      });
      expect(config.conversation_persistence).toEqual({
        enabled: false,
        ttl_hours: 24,
        max_conversations: 10000,
      });
      expect(config.claude_mem).toEqual({
        enabled: false,
        worker_url: "http://127.0.0.1:37777",
        allow_remote: false,
        allow_save: false,
        timeout_ms: 5000,
      });
    } finally {
      cleanupConfig(path);
    }
  });

  test.each([
    ["omitted dashboard", "", false],
    ["empty dashboard", "dashboard: {}", false],
    ["explicitly disabled dashboard", "dashboard:\n  enabled: false", false],
    ["explicitly enabled dashboard", "dashboard:\n  enabled: true", true],
  ])("loads %s", (_label, dashboard, enabled) => {
    const path = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
${dashboard}
`);

    try {
      expect(loadConfig(path).dashboard.enabled).toBe(enabled);
    } finally {
      cleanupConfig(path);
    }
  });

  test("ships with the dashboard disabled in the example configuration", () => {
    expect(loadConfig("config.example.yaml").dashboard.enabled).toBe(false);
  });

  test("accepts a valid detector HTTP URL", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: https://detector.example.com
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.detector_url).toBe("https://detector.example.com");
    } finally {
      cleanupConfig(path);
    }
  });

  test("requires a detector URL", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  enabled: true
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("substitutes DETECTOR_URL from the environment", () => {
    const previousDetectorUrl = process.env.DETECTOR_URL;
    process.env.DETECTOR_URL = "http://detector.internal:7000";
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: \${DETECTOR_URL:-http://localhost:5002}
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.detector_url).toBe("http://detector.internal:7000");
    } finally {
      if (previousDetectorUrl === undefined) {
        delete process.env.DETECTOR_URL;
      } else {
        process.env.DETECTOR_URL = previousDetectorUrl;
      }
      cleanupConfig(path);
    }
  });

  test("rejects an invalid detector URL", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: not-a-url
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("uses the default Codex provider base URL", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.providers.codex.base_url).toBe("https://chatgpt.com/backend-api/codex");
    } finally {
      cleanupConfig(path);
    }
  });

  test("accepts a custom Codex provider base URL", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
  codex:
    base_url: http://localhost:4000/codex
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.providers.codex.base_url).toBe("http://localhost:4000/codex");
    } finally {
      cleanupConfig(path);
    }
  });

  test("enables all supported secret entity types by default", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.secrets_detection.entities).toEqual([
        "OPENSSH_PRIVATE_KEY",
        "PEM_PRIVATE_KEY",
        "API_KEY_SK",
        "API_KEY_AWS",
        "API_KEY_GITHUB",
        "JWT_TOKEN",
        "BEARER_TOKEN",
        "ENV_PASSWORD",
        "ENV_SECRET",
        "CONNECTION_STRING",
      ]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("defaults PII and secrets scan roles to input-controlled content", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.scan_roles).toEqual(["user", "tool", "function", "mcp"]);
      expect(config.secrets_detection.scan_roles).toEqual(["user", "tool", "function", "mcp"]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("falls back to default scan roles when configured empty", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
  scan_roles: []
secrets_detection:
  scan_roles: []
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.scan_roles).toEqual(["user", "tool", "function", "mcp"]);
      expect(config.secrets_detection.scan_roles).toEqual(["user", "tool", "function", "mcp"]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("rejects unknown scan roles", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
  scan_roles:
    - users
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("accepts denylist_scan_roles and rejects unknown roles", () => {
    const validPath = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
masking:
  denylist_scan_roles: [user, system]
pii_detection:
  detector_url: http://localhost:5002
`);
    const invalidPath = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
masking:
  denylist_scan_roles: [users]
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      expect(loadConfig(validPath).masking.denylist_scan_roles).toEqual(["user", "system"]);
      expect(() => loadConfig(invalidPath)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(validPath);
      cleanupConfig(invalidPath);
    }
  });

  test("accepts masking allowlist and denylist patterns", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
masking:
  allowlist:
    - "Acme Corp"
    - pattern: 'TEST-\\d+'
      regex: true
  denylist:
    - pattern: "ProjectX"
      type: PROJECT_NAME
    - pattern: 'CUST-\\d{6}'
      type: CUSTOMER_ID
      regex: true
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.masking.allowlist).toEqual([
        { pattern: "You are Claude Code, Anthropic's official CLI for Claude.", regex: false },
        { pattern: "Acme Corp", regex: false },
        { pattern: "TEST-\\d+", regex: true },
      ]);
      expect(config.masking.denylist).toEqual([
        { pattern: "ProjectX", type: "PROJECT_NAME", regex: false },
        { pattern: "CUST-\\d{6}", type: "CUSTOMER_ID", regex: true },
      ]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("accepts phone regions as comma-separated config", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
  phone_regions: us,gb,in
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.phone_regions).toEqual(["US", "GB", "IN"]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("defaults to international-only phone detection", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.phone_regions).toEqual([]);
    } finally {
      cleanupConfig(path);
    }
  });

  test("defaults PII detector timeout to 30 seconds", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.detector_timeout).toBe(30);
    } finally {
      cleanupConfig(path);
    }
  });

  test("accepts PII detector timeout override", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
  detector_timeout: \${DETECTOR_TIMEOUT:-300}
`);

    try {
      const config = loadConfig(path);

      expect(config.pii_detection.detector_timeout).toBe(300);
    } finally {
      cleanupConfig(path);
    }
  });

  test("defaults request logging to SQLite", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      const config = loadConfig(path);

      expect(config.logging.driver).toBe("sqlite");
      expect(config.logging.database).toBe("./data/pasteguard.db");
      expect(config.logging.postgres_url).toBeUndefined();
    } finally {
      cleanupConfig(path);
    }
  });

  test("accepts Postgres request logging config", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
logging:
  driver: postgres
  postgres_url: \${POSTGRES_URL:-postgres://pasteguard:pasteguard@localhost:5432/pasteguard}
`);

    try {
      const config = loadConfig(path);

      expect(config.logging.driver).toBe("postgres");
      expect(config.logging.postgres_url).toBe(
        "postgres://pasteguard:pasteguard@localhost:5432/pasteguard",
      );
    } finally {
      cleanupConfig(path);
    }
  });

  test("requires postgres_url for Postgres request logging", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
logging:
  driver: postgres
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("rejects invalid phone region codes", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
pii_detection:
  detector_url: http://localhost:5002
  phone_regions:
    - USA
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("rejects invalid masking allowlist regex patterns", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
masking:
  allowlist:
    - pattern: "[Acme"
      regex: true
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("rejects invalid masking denylist regex patterns", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
masking:
  denylist:
    - pattern: "[ProjectX"
      type: PROJECT_NAME
      regex: true
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("rejects denylist regex patterns that match the empty string", () => {
    const path = writeConfig(`
mode: mask
providers:
  openai: {}
  anthropic: {}
masking:
  denylist:
    - pattern: 'x*'
      type: NUM
      regex: true
pii_detection:
  detector_url: http://localhost:5002
`);

    try {
      expect(() => loadConfig(path)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(path);
    }
  });

  test("telemetry defaults to no OTLP forwarding", () => {
    const path = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
`);
    try {
      expect(loadConfig(path).telemetry).toEqual({});
    } finally {
      cleanupConfig(path);
    }
  });

  test("telemetry.otlp_forward applies defaults for headers and timeout", () => {
    const path = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
telemetry:
  otlp_forward:
    url: http://collector:4318/v1/traces
`);
    try {
      expect(loadConfig(path).telemetry).toEqual({
        otlp_forward: {
          url: "http://collector:4318/v1/traces",
          headers: {},
          timeout_ms: 10000,
        },
      });
    } finally {
      cleanupConfig(path);
    }
  });

  test("telemetry.otlp_forward rejects a non-URL target", () => {
    const path = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
telemetry:
  otlp_forward:
    url: not-a-url
`);
    try {
      expect(() => loadConfig(path)).toThrow();
    } finally {
      cleanupConfig(path);
    }
  });

  test("telemetry.otlp_forward rejects headers that fetch cannot send", () => {
    const path = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
telemetry:
  otlp_forward:
    url: http://collector:4318/v1/traces
    headers:
      "bad name": value
`);
    try {
      expect(() => loadConfig(path)).toThrow();
    } finally {
      cleanupConfig(path);
    }
  });

  test("ships with claude_mem disabled in the example configuration", () => {
    const example = loadConfig("config.example.yaml");
    expect(example.claude_mem.enabled).toBe(false);
    expect(example.claude_mem.allow_save).toBe(false);
    expect(example.claude_mem.allow_remote).toBe(false);
    expect(example.claude_mem.worker_url).toBe("http://127.0.0.1:37777");
  });

  test("claude_mem rejects non-loopback worker_url unless allow_remote is true", () => {
    const rejectedPath = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
claude_mem:
  enabled: true
  worker_url: https://memory.example.com
`);
    const allowedPath = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
claude_mem:
  enabled: true
  allow_remote: true
  worker_url: https://memory.example.com
`);

    try {
      expect(() => loadConfig(rejectedPath)).toThrow("Invalid configuration");
      expect(loadConfig(allowedPath).claude_mem.worker_url).toBe("https://memory.example.com");
    } finally {
      cleanupConfig(rejectedPath);
      cleanupConfig(allowedPath);
    }
  });

  test("claude_mem rejects embedded credentials and CR/LF in token or project", () => {
    const userinfoPath = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
claude_mem:
  worker_url: http://user:pass@127.0.0.1:37777
`);
    const crlfTokenPath = writeConfig(`
mode: mask
providers: {}
pii_detection:
  detector_url: http://localhost:5002
claude_mem:
  token: "abc\\r\\nX-Injected: 1"
`);

    try {
      expect(() => loadConfig(userinfoPath)).toThrow("Invalid configuration");
      expect(() => loadConfig(crlfTokenPath)).toThrow("Invalid configuration");
    } finally {
      cleanupConfig(userinfoPath);
      cleanupConfig(crlfTokenPath);
    }
  });
});
