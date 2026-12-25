import { describe, expect, test } from "bun:test";
import { type ResponsesRequest, responsesExtractor } from "./responses";

describe("Responses Text Extractor", () => {
  test("infers roles for instructions, messages, tools, and MCP items", () => {
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      instructions: "System Jane jane.system@example.com",
      input: [
        {
          type: "message",
          role: "assistant",
          content: [{ type: "output_text", text: "Assistant Alice alice.assistant@example.com" }],
        },
        {
          type: "message",
          role: "user",
          content: [{ type: "input_text", text: "User Bob bob.user@example.com" }],
        },
        {
          type: "message",
          role: "user",
          content: [
            {
              type: "input_text",
              text: "# AGENTS.md instructions for /repo\n\n<INSTRUCTIONS>\nSystem context\n</INSTRUCTIONS>",
            },
            {
              type: "input_text",
              text: "<environment_context>\n<cwd>/repo</cwd>\n</environment_context>",
            },
            {
              type: "input_text",
              text: "<system-reminder>Internal reminder</system-reminder>",
            },
          ],
        },
        {
          type: "function_call_output",
          output_text: "DATABASE_URL=postgres://admin:secret@db.example.com/app",
        },
        {
          type: "mcp_tool_call",
          output: "MCP result for Charlie charlie@example.com",
        },
        {
          type: "local_shell_call_output",
          output: "Shell output for Dana dana@example.com",
        },
      ],
    };

    expect(
      responsesExtractor.extractTexts(request).map((span) => ({
        path: span.path,
        role: span.role,
        text: span.text,
      })),
    ).toEqual([
      {
        path: "instructions",
        role: "system",
        text: "System Jane jane.system@example.com",
      },
      {
        path: "input[0].content[0].text",
        role: "assistant",
        text: "Assistant Alice alice.assistant@example.com",
      },
      {
        path: "input[1].content[0].text",
        role: "user",
        text: "User Bob bob.user@example.com",
      },
      {
        path: "input[2].content[0].text",
        role: "user",
        text: "# AGENTS.md instructions for /repo\n\n<INSTRUCTIONS>\nSystem context\n</INSTRUCTIONS>",
      },
      {
        path: "input[2].content[1].text",
        role: "user",
        text: "<environment_context>\n<cwd>/repo</cwd>\n</environment_context>",
      },
      {
        path: "input[2].content[2].text",
        role: "user",
        text: "<system-reminder>Internal reminder</system-reminder>",
      },
      {
        path: "input[3].output_text",
        role: "tool",
        text: "DATABASE_URL=postgres://admin:secret@db.example.com/app",
      },
      {
        path: "input[4].output",
        role: "mcp",
        text: "MCP result for Charlie charlie@example.com",
      },
      {
        path: "input[5].output",
        role: "tool",
        text: "Shell output for Dana dana@example.com",
      },
    ]);
  });

  test("extracts tool-call payloads that carry free text", () => {
    const request: ResponsesRequest = {
      model: "gpt-5.5",
      input: [
        {
          type: "code_interpreter_call",
          code: "send('erin@example.com')",
          outputs: [{ type: "logs", logs: "sent to erin@example.com" }],
        },
        { type: "web_search_call", action: { type: "search", query: "Frank frank@example.com" } },
        { type: "file_search_call", queries: ["Grace grace@example.com"] },
        {
          type: "local_shell_call",
          action: { type: "exec", command: ["mail", "heidi@example.com"] },
        },
        { type: "shell_call", action: { commands: ["curl -u ivan:secret https://example.com"] } },
        {
          type: "apply_patch_call",
          operation: { type: "update_file", diff: "+owner = judy@example.com" },
        },
        {
          type: "message",
          role: "assistant",
          content: [{ type: "refusal", refusal: "Cannot help Karl karl@example.com" }],
        },
      ],
    };

    const spans = responsesExtractor.extractTexts(request);
    expect(spans.map((span) => span.path)).toEqual([
      "input[0].code",
      "input[0].outputs[0].logs",
      "input[1].action.query",
      "input[2].queries[0]",
      "input[3].action.command[0]",
      "input[3].action.command[1]",
      "input[4].action.commands[0]",
      "input[5].operation.diff",
      "input[6].content[0].refusal",
    ]);

    const masked = responsesExtractor.applyMasked(
      request,
      spans.map((span) => ({ ...span, maskedText: "[masked]" })),
    );
    expect(JSON.stringify(masked)).not.toContain("@example.com");
    expect(JSON.stringify(masked)).not.toContain("ivan:secret");
  });
});
