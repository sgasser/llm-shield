import { describe, expect, test } from "bun:test";
import { getConfig } from "../config";
import { createPlaceholderContext } from "./context";
import { appendAnthropicSystemText } from "./extractors/anthropic";
import { appendOpenAISystemText } from "./extractors/openai";
import { appendResponsesInstructions } from "./extractors/responses";
import { addPlaceholderInstruction, PLACEHOLDER_INSTRUCTION } from "./placeholder-instruction";

test("the note never contains a real placeholder, because providers echo instructions back", () => {
  expect(PLACEHOLDER_INSTRUCTION).not.toMatch(/\[\[\w+_\d+\]\]/);
});

describe("addPlaceholderInstruction", () => {
  const append = (request: string, text: string) => `${request}|${text}`;
  const enabled = { ...getConfig().masking, placeholder_instruction: true };
  const empty = createPlaceholderContext();
  const masked = { ...empty, mapping: { "[[PERSON_1]]": "Jane" } };

  test.each([
    ["PII", { piiContext: masked, secretsContext: empty }],
    ["secrets", { piiContext: undefined, secretsContext: masked }],
  ])("adds the note when %s were masked", (_label, contexts) => {
    expect(addPlaceholderInstruction("request", append, enabled, contexts)).toBe(
      `request|${PLACEHOLDER_INSTRUCTION}`,
    );
  });

  test("leaves the request alone when nothing was masked", () => {
    const contexts = { piiContext: empty, secretsContext: undefined };
    expect(addPlaceholderInstruction("request", append, enabled, contexts)).toBe("request");
  });

  test.each([undefined, false])("leaves the request alone when set to %p", (setting) => {
    const config = { ...enabled, placeholder_instruction: setting };
    expect(addPlaceholderInstruction("request", append, config, { piiContext: masked })).toBe(
      "request",
    );
  });
});

describe("appendOpenAISystemText", () => {
  const user = { role: "user" as const, content: "Hi" };

  test("adds a system message when the conversation starts without one", () => {
    expect(appendOpenAISystemText({ messages: [user] }, "note").messages).toEqual([
      { role: "system", content: "note" },
      user,
    ]);
  });

  test.each(["system", "developer"] as const)("extends a leading %s message", (role) => {
    const messages = [{ role, content: "Be brief.", name: "app" }, user];
    expect(appendOpenAISystemText({ messages }, "note").messages).toEqual([
      { role, content: "Be brief.\n\nnote", name: "app" },
      user,
    ]);
  });

  test("adds a text part to multipart content", () => {
    const part = { type: "text", text: "Be brief.", cache_control: { type: "ephemeral" } };
    const messages = [{ role: "system" as const, content: [part] }, user];
    expect(appendOpenAISystemText({ messages }, "note").messages[0].content).toEqual([
      part,
      { type: "text", text: "note" },
    ]);
  });
});

describe("appendAnthropicSystemText", () => {
  const request = { model: "claude-test", max_tokens: 1, messages: [] };
  const block = { type: "text" as const, text: "Be brief.", cache_control: { type: "ephemeral" } };

  test.each([
    ["no system prompt", undefined, "note"],
    ["a string", "Be brief.", "Be brief.\n\nnote"],
    ["blocks", [block], [block, { type: "text", text: "note" }]],
  ])("handles %s", (_label, system, expected) => {
    expect(appendAnthropicSystemText({ ...request, system }, "note").system).toEqual(
      expected as string,
    );
  });
});

describe("appendResponsesInstructions", () => {
  test.each([
    ["no instructions", undefined, "note"],
    ["null", null, "note"],
    ["a string", "Be brief.", "Be brief.\n\nnote"],
    ["a value that is not text", [{ role: "system" }], [{ role: "system" }]],
  ])("handles %s", (_label, instructions, expected) => {
    expect(appendResponsesInstructions({ instructions }, "note").instructions).toEqual(expected);
  });
});
