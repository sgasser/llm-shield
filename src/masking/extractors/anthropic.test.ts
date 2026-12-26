import { describe, expect, test } from "bun:test";
import type { PlaceholderContext } from "../../masking/context";
import type {
  AnthropicMessage,
  AnthropicRequest,
  AnthropicResponse,
} from "../../providers/anthropic/types";
import { anthropicExtractor, remaskAnthropicToolUseHistory } from "./anthropic";

/** Claude Code tool_addition block that defines a tool inline */
function toolAddition(description: string) {
  return {
    type: "tool_addition" as const,
    tool: {
      type: "tool_definition" as const,
      definition: {
        name: "send_mail",
        description,
        input_schema: { type: "object" as const, properties: { to: { type: "string" } } },
      },
    },
  };
}

/** Helper to create a minimal request from messages */
function createRequest(
  messages: AnthropicMessage[],
  system?: string | Array<{ type: "text"; text: string }>,
): AnthropicRequest {
  return { model: "claude-3-sonnet-20240229", max_tokens: 1024, messages, system };
}

describe("Anthropic Text Extractor", () => {
  describe("remaskAnthropicToolUseHistory", () => {
    test("remasks exact known numeric primitives without changing unrelated values", () => {
      const phone = 3901234567;
      const request = createRequest([
        {
          role: "assistant",
          content: [
            {
              type: "tool_use",
              id: "tool_phone",
              name: "lookup_contact",
              input: {
                phone,
                asString: String(phone),
                nested: [phone, { phone, unrelated: 3901234568 }, 42.5, true, false, null],
              },
              vendor_metadata: { stable: true },
            },
          ],
        },
      ]);
      const context: PlaceholderContext = {
        mapping: { "[[PHONE_NUMBER_1]]": String(phone) },
        reverseMapping: {},
        counters: { PHONE_NUMBER: 1 },
      };

      const result = remaskAnthropicToolUseHistory(request, context);

      expect(result.messages[0]).toEqual({
        role: "assistant",
        content: [
          {
            type: "tool_use",
            id: "tool_phone",
            name: "lookup_contact",
            input: {
              phone: "[[PHONE_NUMBER_1]]",
              asString: "[[PHONE_NUMBER_1]]",
              nested: [
                "[[PHONE_NUMBER_1]]",
                { phone: "[[PHONE_NUMBER_1]]", unrelated: 3901234568 },
                42.5,
                true,
                false,
                null,
              ],
            },
            vendor_metadata: { stable: true },
          },
        ],
      });
    });
  });

  describe("extractTexts", () => {
    test("extracts text from string content", () => {
      const request = createRequest([
        { role: "user", content: "Hello world" },
        { role: "assistant", content: "Hi there" },
      ]);

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toHaveLength(2);
      expect(spans[0]).toEqual({
        text: "Hello world",
        path: "messages[0].content",
        messageIndex: 0,
        partIndex: 0,
        role: "user",
      });
      expect(spans[1]).toEqual({
        text: "Hi there",
        path: "messages[1].content",
        messageIndex: 1,
        partIndex: 0,
        role: "assistant",
      });
    });

    test("extracts text from system string", () => {
      const request = createRequest(
        [{ role: "user", content: "Hello" }],
        "You are a helpful assistant",
      );

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toHaveLength(2);
      // System comes first with messageIndex: -1
      expect(spans[0]).toEqual({
        text: "You are a helpful assistant",
        path: "system",
        messageIndex: -1,
        partIndex: 0,
        role: "system",
      });
      expect(spans[1]).toEqual({
        text: "Hello",
        path: "messages[0].content",
        messageIndex: 0,
        partIndex: 0,
        role: "user",
      });
    });

    test("extracts Claude Code system role messages", () => {
      const request = createRequest([
        { role: "user", content: "Hello" },
        { role: "system", content: "Tool context reminder" },
      ]);

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toHaveLength(2);
      expect(spans[1]).toEqual({
        text: "Tool context reminder",
        path: "messages[1].content",
        messageIndex: 1,
        partIndex: 0,
        role: "system",
      });
    });

    test("extracts tool_addition descriptions with the role of their container", () => {
      const request: AnthropicRequest = {
        ...createRequest([
          { role: "user", content: "Hello" },
          {
            role: "system",
            content: [
              { type: "tool_addition", tool: { type: "tool_reference", name: "Read" } },
              toolAddition("Mail john@example.com"),
              { type: "tool_removal", tool: { type: "tool_reference", name: "Write" } },
            ],
          },
        ]),
        system: [toolAddition("System tool for john@example.com")],
      };

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toEqual([
        {
          text: "System tool for john@example.com",
          path: "system[0].tool.definition.description",
          messageIndex: -1,
          partIndex: 0,
          role: "system",
        },
        {
          text: "Hello",
          path: "messages[0].content",
          messageIndex: 0,
          partIndex: 0,
          role: "user",
        },
        {
          text: "Mail john@example.com",
          path: "messages[1].content[1].tool.definition.description",
          messageIndex: 1,
          partIndex: 1,
          role: "system",
        },
      ]);
    });

    test("extracts text from system array", () => {
      const request = createRequest(
        [{ role: "user", content: "Hello" }],
        [
          { type: "text", text: "First system part" },
          { type: "text", text: "Second system part" },
        ],
      );

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toHaveLength(3);
      expect(spans[0]).toEqual({
        text: "First system part",
        path: "system[0].text",
        messageIndex: -1,
        partIndex: 0,
        role: "system",
      });
      expect(spans[1]).toEqual({
        text: "Second system part",
        path: "system[1].text",
        messageIndex: -1,
        partIndex: 1,
        role: "system",
      });
      expect(spans[2].role).toBe("user");
    });

    test("extracts text from text blocks in array content", () => {
      const request = createRequest([
        {
          role: "user",
          content: [
            { type: "text", text: "Describe this image:" },
            { type: "image", source: { type: "base64", media_type: "image/png", data: "abc123" } },
            { type: "text", text: "Be detailed" },
          ],
        },
      ]);

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toHaveLength(2);
      expect(spans[0]).toEqual({
        text: "Describe this image:",
        path: "messages[0].content[0].text",
        messageIndex: 0,
        partIndex: 0,
        role: "user",
      });
      expect(spans[1]).toEqual({
        text: "Be detailed",
        path: "messages[0].content[2].text",
        messageIndex: 0,
        partIndex: 2,
        role: "user",
      });
    });

    test("extracts text from thinking blocks", () => {
      const request = createRequest([
        {
          role: "assistant",
          content: [
            { type: "thinking", thinking: "Let me think about this..." },
            { type: "text", text: "Here's my answer" },
          ],
        },
      ]);

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toHaveLength(2);
      expect(spans[0]).toEqual({
        text: "Let me think about this...",
        path: "messages[0].content[0].thinking",
        messageIndex: 0,
        partIndex: 0,
        role: "assistant",
      });
      expect(spans[1]).toEqual({
        text: "Here's my answer",
        path: "messages[0].content[1].text",
        messageIndex: 0,
        partIndex: 1,
        role: "assistant",
      });
    });

    test("extracts text from tool_result with string content", () => {
      const request = createRequest([
        {
          role: "user",
          content: [{ type: "tool_result", tool_use_id: "tool_123", content: "Tool output here" }],
        },
      ]);

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toHaveLength(1);
      expect(spans[0]).toEqual({
        text: "Tool output here",
        path: "messages[0].content[0].content",
        messageIndex: 0,
        partIndex: 0,
        role: "tool",
      });
    });

    test("extracts text from tool_result with array content, skipping images", () => {
      const request = createRequest([
        {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "tool_123",
              content: [
                { type: "text", text: "First text block" },
                { type: "image", source: { type: "base64", media_type: "image/png", data: "abc" } },
                { type: "text", text: "Second text block" },
              ],
            },
          ],
        },
      ]);

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toHaveLength(2);
      expect(spans[0]).toEqual({
        text: "First text block",
        path: "messages[0].content[0].content[0].text",
        messageIndex: 0,
        partIndex: 0,
        nestedPartIndex: 0,
        role: "tool",
      });
      expect(spans[1]).toEqual({
        text: "Second text block",
        path: "messages[0].content[0].content[2].text",
        messageIndex: 0,
        partIndex: 0,
        nestedPartIndex: 2,
        role: "tool",
      });
    });

    test("handles mixed string and array content", () => {
      const request = createRequest([
        { role: "user", content: "Simple message" },
        {
          role: "assistant",
          content: [{ type: "text", text: "Complex response" }],
        },
        { role: "user", content: "Another simple one" },
      ]);

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toHaveLength(3);
      expect(spans[0].messageIndex).toBe(0);
      expect(spans[0].role).toBe("user");
      expect(spans[1].messageIndex).toBe(1);
      expect(spans[1].role).toBe("assistant");
      expect(spans[2].messageIndex).toBe(2);
      expect(spans[2].role).toBe("user");
    });

    test("skips redacted_thinking blocks", () => {
      const request = createRequest([
        {
          role: "assistant",
          content: [
            { type: "redacted_thinking", data: "encrypted_data" },
            { type: "text", text: "Visible response" },
          ],
        },
      ]);

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toHaveLength(1);
      expect(spans[0].text).toBe("Visible response");
    });

    test("skips image blocks", () => {
      const request = createRequest([
        {
          role: "user",
          content: [
            { type: "text", text: "Look at this" },
            { type: "image", source: { type: "base64", media_type: "image/png", data: "abc" } },
          ],
        },
      ]);

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toHaveLength(1);
      expect(spans[0].text).toBe("Look at this");
    });

    test("skips tool_use blocks", () => {
      const request = createRequest([
        {
          role: "assistant",
          content: [
            { type: "text", text: "Using a tool" },
            { type: "tool_use", id: "tool_1", name: "calculator", input: { x: 5 } },
          ],
        },
      ]);

      const spans = anthropicExtractor.extractTexts(request);

      expect(spans).toHaveLength(1);
      expect(spans[0].text).toBe("Using a tool");
    });

    test("handles empty messages array", () => {
      const request = createRequest([]);
      const spans = anthropicExtractor.extractTexts(request);
      expect(spans).toHaveLength(0);
    });

    test("handles empty content", () => {
      const request = createRequest([{ role: "user", content: "" }]);
      const spans = anthropicExtractor.extractTexts(request);
      expect(spans).toHaveLength(0);
    });
  });

  describe("applyMasked", () => {
    test("applies masked text to string content", () => {
      const request = createRequest([{ role: "user", content: "My email is john@example.com" }]);

      const maskedSpans = [
        {
          path: "messages[0].content",
          maskedText: "My email is [[EMAIL_ADDRESS_1]]",
          messageIndex: 0,
          partIndex: 0,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);

      expect(result.messages[0].content).toBe("My email is [[EMAIL_ADDRESS_1]]");
    });

    test("applies masked text to system string", () => {
      const request = createRequest(
        [{ role: "user", content: "Hello" }],
        "You are helping John Smith",
      );

      const maskedSpans = [
        {
          path: "system",
          maskedText: "You are helping [[PERSON_1]]",
          messageIndex: -1,
          partIndex: 0,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);

      expect(result.system).toBe("You are helping [[PERSON_1]]");
    });

    test("applies masked text to tool_addition descriptions only", () => {
      const request: AnthropicRequest = {
        ...createRequest([
          { role: "system", content: [{ ...toolAddition("Mail john@example.com"), extra: 1 }] },
        ]),
        system: [toolAddition("System tool for john@example.com")],
      };

      const result = anthropicExtractor.applyMasked(request, [
        {
          path: "system[0].tool.definition.description",
          maskedText: "System tool for [[EMAIL_ADDRESS_1]]",
          messageIndex: -1,
          partIndex: 0,
        },
        {
          path: "messages[0].content[0].tool.definition.description",
          maskedText: "Mail [[EMAIL_ADDRESS_1]]",
          messageIndex: 0,
          partIndex: 0,
        },
      ]);

      expect(result.system).toEqual([toolAddition("System tool for [[EMAIL_ADDRESS_1]]")]);
      expect(result.messages[0].content).toEqual([
        { ...toolAddition("Mail [[EMAIL_ADDRESS_1]]"), extra: 1 },
      ]);
    });

    test("applies masked text to system array", () => {
      const request = createRequest(
        [{ role: "user", content: "Hello" }],
        [
          { type: "text", text: "Help John Smith" },
          { type: "text", text: "His email is john@test.com" },
        ],
      );

      const maskedSpans = [
        {
          path: "system[0].text",
          maskedText: "Help [[PERSON_1]]",
          messageIndex: -1,
          partIndex: 0,
        },
        {
          path: "system[1].text",
          maskedText: "His email is [[EMAIL_ADDRESS_1]]",
          messageIndex: -1,
          partIndex: 1,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);
      const system = result.system as Array<{ type: string; text: string }>;

      expect(system[0].text).toBe("Help [[PERSON_1]]");
      expect(system[1].text).toBe("His email is [[EMAIL_ADDRESS_1]]");
    });

    test("applies masked text to text blocks", () => {
      const request = createRequest([
        {
          role: "user",
          content: [
            { type: "text", text: "Contact: john@example.com" },
            { type: "image", source: { type: "base64", media_type: "image/png", data: "abc" } },
            { type: "text", text: "Phone: 555-1234" },
          ],
        },
      ]);

      const maskedSpans = [
        {
          path: "messages[0].content[0].text",
          maskedText: "Contact: [[EMAIL_ADDRESS_1]]",
          messageIndex: 0,
          partIndex: 0,
        },
        {
          path: "messages[0].content[2].text",
          maskedText: "Phone: [[PHONE_NUMBER_1]]",
          messageIndex: 0,
          partIndex: 2,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);
      const content = result.messages[0].content as Array<{ type: string; text?: string }>;

      expect(content[0].text).toBe("Contact: [[EMAIL_ADDRESS_1]]");
      expect(content[1].type).toBe("image"); // Unchanged
      expect(content[2].text).toBe("Phone: [[PHONE_NUMBER_1]]");
    });

    test("applies masked text to thinking blocks", () => {
      const request = createRequest([
        {
          role: "assistant",
          content: [{ type: "thinking", thinking: "User John Smith mentioned..." }],
        },
      ]);

      const maskedSpans = [
        {
          path: "messages[0].content[0].thinking",
          maskedText: "User [[PERSON_1]] mentioned...",
          messageIndex: 0,
          partIndex: 0,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);
      const content = result.messages[0].content as Array<{ type: string; thinking?: string }>;

      expect(content[0].thinking).toBe("User [[PERSON_1]] mentioned...");
    });

    test("applies masked text to tool_result with string content", () => {
      const request = createRequest([
        {
          role: "user",
          content: [
            { type: "tool_result", tool_use_id: "tool_1", content: "Result for john@test.com" },
          ],
        },
      ]);

      const maskedSpans = [
        {
          path: "messages[0].content[0].content",
          maskedText: "Result for [[EMAIL_ADDRESS_1]]",
          messageIndex: 0,
          partIndex: 0,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);
      const content = result.messages[0].content as Array<{ type: string; content?: string }>;

      expect(content[0].content).toBe("Result for [[EMAIL_ADDRESS_1]]");
    });

    test("applies masked text to tool_result with array content, preserving images", () => {
      const request = createRequest([
        {
          role: "user",
          content: [
            {
              type: "tool_result",
              tool_use_id: "tool_1",
              content: [
                { type: "text", text: "Screenshot of john@test.com profile" },
                {
                  type: "image",
                  source: { type: "base64", media_type: "image/png", data: "abc123" },
                },
                { type: "text", text: "End of results" },
              ],
            },
          ],
        },
      ]);

      const maskedSpans = [
        {
          path: "messages[0].content[0].content[0].text",
          maskedText: "Screenshot of [[EMAIL_ADDRESS_1]] profile",
          messageIndex: 0,
          partIndex: 0,
          nestedPartIndex: 0,
        },
        {
          path: "messages[0].content[0].content[2].text",
          maskedText: "End of results",
          messageIndex: 0,
          partIndex: 0,
          nestedPartIndex: 2,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);
      const content = result.messages[0].content as Array<{
        type: string;
        content?: Array<{ type: string; text?: string; source?: unknown }>;
      }>;

      const nestedContent = content[0].content!;
      expect(nestedContent).toHaveLength(3);
      expect(nestedContent[0].type).toBe("text");
      expect(nestedContent[0].text).toBe("Screenshot of [[EMAIL_ADDRESS_1]] profile");
      expect(nestedContent[1].type).toBe("image");
      expect(nestedContent[1].source).toEqual({
        type: "base64",
        media_type: "image/png",
        data: "abc123",
      });
      expect(nestedContent[2].type).toBe("text");
      expect(nestedContent[2].text).toBe("End of results");
    });

    test("preserves messages without masked spans", () => {
      const request = createRequest([
        { role: "user", content: "No PII here" },
        { role: "assistant", content: "My email is john@example.com" },
      ]);

      const maskedSpans = [
        {
          path: "messages[1].content",
          maskedText: "My email is [[EMAIL_ADDRESS_1]]",
          messageIndex: 1,
          partIndex: 0,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);

      expect(result.messages[0].content).toBe("No PII here"); // Unchanged
      expect(result.messages[1].content).toBe("My email is [[EMAIL_ADDRESS_1]]");
    });

    test("preserves message roles", () => {
      const request = createRequest([
        { role: "user", content: "Hello" },
        { role: "assistant", content: "Hi" },
      ]);

      const maskedSpans = [
        { path: "messages[0].content", maskedText: "Masked", messageIndex: 0, partIndex: 0 },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);

      expect(result.messages[0].role).toBe("user");
      expect(result.messages[1].role).toBe("assistant");
    });

    test("creates deep copy of messages", () => {
      const request = createRequest([
        {
          role: "user",
          content: [{ type: "text", text: "Original" }],
        },
      ]);

      const maskedSpans = [
        {
          path: "messages[0].content[0].text",
          maskedText: "Masked",
          messageIndex: 0,
          partIndex: 0,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);

      // Original should be unchanged
      expect((request.messages[0].content as Array<{ text: string }>)[0].text).toBe("Original");
      expect((result.messages[0].content as Array<{ text: string }>)[0].text).toBe("Masked");
    });
  });

  describe("unmaskResponse", () => {
    test("unmasks placeholders in response content", () => {
      const response: AnthropicResponse = {
        id: "msg_123",
        type: "message",
        role: "assistant",
        content: [{ type: "text", text: "Hello [[PERSON_1]], your email is [[EMAIL_ADDRESS_1]]" }],
        model: "claude-3-sonnet-20240229",
        stop_reason: "end_turn",
        stop_sequence: null,
        usage: { input_tokens: 10, output_tokens: 5 },
      };

      const context: PlaceholderContext = {
        mapping: {
          "[[PERSON_1]]": "John",
          "[[EMAIL_ADDRESS_1]]": "john@example.com",
        },
        reverseMapping: {
          John: "[[PERSON_1]]",
          "john@example.com": "[[EMAIL_ADDRESS_1]]",
        },
        counters: { PERSON: 1, EMAIL_ADDRESS: 1 },
      };

      const result = anthropicExtractor.unmaskResponse(response, context);

      expect((result.content[0] as { text: string }).text).toBe(
        "Hello John, your email is john@example.com",
      );
    });

    test("applies formatValue function when provided", () => {
      const response: AnthropicResponse = {
        id: "msg_123",
        type: "message",
        role: "assistant",
        content: [{ type: "text", text: "Hello [[PERSON_1]]" }],
        model: "claude-3-sonnet-20240229",
        stop_reason: "end_turn",
        stop_sequence: null,
        usage: { input_tokens: 10, output_tokens: 5 },
      };

      const context: PlaceholderContext = {
        mapping: { "[[PERSON_1]]": "John" },
        reverseMapping: { John: "[[PERSON_1]]" },
        counters: { PERSON: 1 },
      };

      const result = anthropicExtractor.unmaskResponse(
        response,
        context,
        (val) => `[protected]${val}`,
      );

      expect((result.content[0] as { text: string }).text).toBe("Hello [protected]John");
    });

    test("recursively unmasks string leaves in tool_use input", () => {
      const response: AnthropicResponse = {
        id: "msg_tool",
        type: "message",
        role: "assistant",
        content: [
          { type: "text", text: "Calling for [[PERSON_1]]" },
          {
            type: "tool_use",
            id: "tool_1",
            name: "create_record",
            input: {
              contact: "[[PERSON_1]] <[[EMAIL_ADDRESS_1]]>",
              nested: {
                values: [
                  "token [[SECRET_API_KEY_1]]",
                  42,
                  true,
                  null,
                  { note: "Email: [[EMAIL_ADDRESS_1]]" },
                ],
              },
              "[[PERSON_1]]": "keys stay masked",
            },
            caller: { source: "fixture" },
          },
        ],
        model: "claude-3-sonnet-20240229",
        stop_reason: "tool_use",
        stop_sequence: null,
        usage: { input_tokens: 10, output_tokens: 5 },
      };
      const context: PlaceholderContext = {
        mapping: {
          "[[PERSON_1]]": "Alice",
          "[[EMAIL_ADDRESS_1]]": "alice@example.com",
          "[[SECRET_API_KEY_1]]": "sk-test-value",
        },
        reverseMapping: {},
        counters: {},
      };

      const result = anthropicExtractor.unmaskResponse(
        response,
        context,
        (value) => `[protected]${value}`,
      );
      const toolUse = result.content[1];

      expect(result.content[0]).toEqual({ type: "text", text: "Calling for [protected]Alice" });
      expect(toolUse).toEqual({
        ...response.content[1],
        input: {
          contact: "[protected]Alice <[protected]alice@example.com>",
          nested: {
            values: [
              "token [protected]sk-test-value",
              42,
              true,
              null,
              { note: "Email: [protected]alice@example.com" },
            ],
          },
          "[[PERSON_1]]": "keys stay masked",
        },
      });
      expect(response.content[1]).not.toBe(toolUse);
    });

    test("handles multiple text blocks", () => {
      const response: AnthropicResponse = {
        id: "msg_123",
        type: "message",
        role: "assistant",
        content: [
          { type: "text", text: "First: [[PERSON_1]]" },
          { type: "text", text: "Second: [[PERSON_1]]" },
        ],
        model: "claude-3-sonnet-20240229",
        stop_reason: "end_turn",
        stop_sequence: null,
        usage: { input_tokens: 10, output_tokens: 5 },
      };

      const context: PlaceholderContext = {
        mapping: { "[[PERSON_1]]": "Alice" },
        reverseMapping: { Alice: "[[PERSON_1]]" },
        counters: { PERSON: 1 },
      };

      const result = anthropicExtractor.unmaskResponse(response, context);

      expect((result.content[0] as { text: string }).text).toBe("First: Alice");
      expect((result.content[1] as { text: string }).text).toBe("Second: Alice");
    });

    test("preserves non-text blocks", () => {
      const response: AnthropicResponse = {
        id: "msg_123",
        type: "message",
        role: "assistant",
        content: [
          { type: "text", text: "[[PERSON_1]]" },
          { type: "tool_use", id: "tool_1", name: "calculator", input: { x: 5 } },
        ],
        model: "claude-3-sonnet-20240229",
        stop_reason: "end_turn",
        stop_sequence: null,
        usage: { input_tokens: 10, output_tokens: 5 },
      };

      const context: PlaceholderContext = {
        mapping: { "[[PERSON_1]]": "Bob" },
        reverseMapping: { Bob: "[[PERSON_1]]" },
        counters: { PERSON: 1 },
      };

      const result = anthropicExtractor.unmaskResponse(response, context);

      expect((result.content[0] as { text: string }).text).toBe("Bob");
      expect(result.content[1].type).toBe("tool_use");
    });

    test("preserves response structure", () => {
      const response: AnthropicResponse = {
        id: "resp_abc",
        type: "message",
        role: "assistant",
        content: [{ type: "text", text: "Test" }],
        model: "claude-3-opus",
        stop_reason: "max_tokens",
        stop_sequence: "END",
        usage: { input_tokens: 100, output_tokens: 50 },
      };

      const context: PlaceholderContext = {
        mapping: {},
        reverseMapping: {},
        counters: {},
      };

      const result = anthropicExtractor.unmaskResponse(response, context);

      expect(result.id).toBe("resp_abc");
      expect(result.model).toBe("claude-3-opus");
      expect(result.stop_reason).toBe("max_tokens");
      expect(result.stop_sequence).toBe("END");
      expect(result.usage).toEqual({ input_tokens: 100, output_tokens: 50 });
    });

    test("handles empty mapping", () => {
      const response: AnthropicResponse = {
        id: "msg_123",
        type: "message",
        role: "assistant",
        content: [{ type: "text", text: "No placeholders here" }],
        model: "claude-3-sonnet-20240229",
        stop_reason: "end_turn",
        stop_sequence: null,
        usage: { input_tokens: 10, output_tokens: 5 },
      };

      const context: PlaceholderContext = {
        mapping: {},
        reverseMapping: {},
        counters: {},
      };

      const result = anthropicExtractor.unmaskResponse(response, context);

      expect((result.content[0] as { text: string }).text).toBe("No placeholders here");
    });
  });

  describe("cache_control preservation", () => {
    test("preserves cache_control on text block through applyMasked", () => {
      const request = createRequest([
        {
          role: "user",
          content: [
            {
              type: "text",
              text: "Contact john@example.com",
              cache_control: { type: "ephemeral" },
              // biome-ignore lint/suspicious/noExplicitAny: testing unknown field preservation
            } as any,
          ],
        },
      ]);

      const maskedSpans = [
        {
          path: "messages[0].content[0].text",
          maskedText: "Contact [[EMAIL_ADDRESS_1]]",
          messageIndex: 0,
          partIndex: 0,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);
      // biome-ignore lint/suspicious/noExplicitAny: testing unknown field preservation
      const block = (result.messages[0].content as any[])[0];

      expect(block.text).toBe("Contact [[EMAIL_ADDRESS_1]]");
      expect(block.cache_control).toEqual({ type: "ephemeral" });
    });

    test("preserves cache_control on system prompt block through applyMasked", () => {
      const request = createRequest(
        [{ role: "user", content: "Hello" }],
        [
          {
            type: "text",
            text: "You are an assistant. User is John Doe.",
            cache_control: { type: "ephemeral" },
            // biome-ignore lint/suspicious/noExplicitAny: testing unknown field preservation
          } as any,
        ],
      );

      const maskedSpans = [
        {
          path: "system[0].text",
          maskedText: "You are an assistant. User is [[PERSON_1]].",
          messageIndex: -1,
          partIndex: 0,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);
      // biome-ignore lint/suspicious/noExplicitAny: testing unknown field preservation
      const block = (result.system as any[])[0];

      expect(block.text).toBe("You are an assistant. User is [[PERSON_1]].");
      expect(block.cache_control).toEqual({ type: "ephemeral" });
    });

    test("preserves unknown fields on message through applyMasked", () => {
      const request = createRequest([
        {
          role: "user",
          content: "Hello",
          extra_field: "preserved",
          // biome-ignore lint/suspicious/noExplicitAny: testing unknown field preservation
        } as any,
      ]);

      const maskedSpans = [
        {
          path: "messages[0].content",
          maskedText: "Hello",
          messageIndex: 0,
          partIndex: 0,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);

      // biome-ignore lint/suspicious/noExplicitAny: testing unknown field preservation
      expect((result.messages[0] as any).extra_field).toBe("preserved");
    });

    test("preserves cache_control when no masking is applied", () => {
      const request = createRequest([
        {
          role: "user",
          content: [
            {
              type: "text",
              text: "No PII here",
              cache_control: { type: "ephemeral" },
              // biome-ignore lint/suspicious/noExplicitAny: testing unknown field preservation
            } as any,
          ],
        },
      ]);

      // applyMasked with no-op span (text unchanged)
      const maskedSpans = [
        {
          path: "messages[0].content[0].text",
          maskedText: "No PII here",
          messageIndex: 0,
          partIndex: 0,
        },
      ];

      const result = anthropicExtractor.applyMasked(request, maskedSpans);
      // biome-ignore lint/suspicious/noExplicitAny: testing unknown field preservation
      const block = (result.messages[0].content as any[])[0];

      expect(block.cache_control).toEqual({ type: "ephemeral" });
    });
  });

  test("extracts and masks replayed tool_use input leaves", () => {
    const request = createRequest([
      {
        role: "assistant",
        content: [
          {
            type: "tool_use",
            id: "toolu_1",
            name: "send",
            input: { to: "alice@example.com", nested: { note: "call Alice" }, count: 3 },
          },
        ],
      },
    ]);
    const spans = anthropicExtractor.extractTexts(request);
    expect(spans.map((span) => span.text)).toEqual(["alice@example.com", "call Alice"]);
    expect(spans.every((span) => span.role === "tool")).toBe(true);

    const result = anthropicExtractor.applyMasked(
      request,
      spans.map((span, i) => ({
        ...span,
        maskedText: i === 0 ? "[[EMAIL_1]]" : "call [[PERSON_1]]",
      })),
    );
    const content = result.messages[0].content;
    if (!Array.isArray(content)) throw new Error("expected content blocks");
    const block = content[0];
    if (block.type !== "tool_use") throw new Error("expected tool_use");
    expect(block.input).toEqual({
      to: "[[EMAIL_1]]",
      nested: { note: "call [[PERSON_1]]" },
      count: 3,
    });
  });
});
