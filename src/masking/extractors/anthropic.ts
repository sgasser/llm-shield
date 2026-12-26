/**
 * Anthropic request extractor for format-agnostic masking
 *
 * Extracts text from Anthropic request structures and handles unmasking
 * in responses. Anthropic has different content types:
 * - String content (simple)
 * - Content blocks array (text, image, tool_use, tool_result, thinking)
 * - System prompt (string or content blocks) - SEPARATE from messages
 *
 * System spans use messageIndex -1 to distinguish from message spans.
 */

import { type PlaceholderContext, restorePlaceholders } from "../../masking/context";
import type {
  AnthropicRequest,
  AnthropicResponse,
  ContentBlock,
  TextBlock,
  ThinkingBlock,
  ToolAdditionBlock,
  ToolResultBlock,
  ToolUseBlock,
} from "../../providers/anthropic/types";
import type { MaskedSpan, RequestExtractor, TextSpan } from "../types";

/** System content uses messageIndex -1 */
const SYSTEM_MESSAGE_INDEX = -1;

export function unmaskAnthropicToolInput(
  value: unknown,
  context: PlaceholderContext,
  formatValue?: (original: string) => string,
): unknown {
  if (typeof value === "string") {
    return restorePlaceholders(value, context, formatValue);
  }

  if (Array.isArray(value)) {
    return value.map((item) => unmaskAnthropicToolInput(item, context, formatValue));
  }

  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [
        key,
        unmaskAnthropicToolInput(item, context, formatValue),
      ]),
    );
  }

  return value;
}

function remaskAnthropicToolInput(
  value: unknown,
  contexts: Array<PlaceholderContext | undefined>,
): unknown {
  if (typeof value === "string") {
    let result = value;
    const replacements = contexts
      .flatMap((context) => (context ? Object.entries(context.mapping) : []))
      .sort(([, left], [, right]) => right.length - left.length);

    for (const [placeholder, original] of replacements) {
      if (original) result = result.split(original).join(placeholder);
    }

    return result;
  }

  if (typeof value === "number" && Number.isFinite(value)) {
    const original = String(value);
    for (const context of contexts) {
      for (const [placeholder, knownValue] of Object.entries(context?.mapping ?? {})) {
        if (knownValue === original) return placeholder;
      }
    }
  }

  if (Array.isArray(value)) {
    return value.map((item) => remaskAnthropicToolInput(item, contexts));
  }

  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [key, remaskAnthropicToolInput(item, contexts)]),
    );
  }

  return value;
}

export function remaskAnthropicToolUseHistory(
  request: AnthropicRequest,
  piiContext: PlaceholderContext | undefined,
  secretsContext?: PlaceholderContext,
): AnthropicRequest {
  const contexts = [piiContext, secretsContext];
  if (!contexts.some((context) => context && Object.keys(context.mapping).length > 0)) {
    return request;
  }

  return {
    ...request,
    messages: request.messages.map((message) => {
      if (message.role !== "assistant" || !Array.isArray(message.content)) return message;

      return {
        ...message,
        content: message.content.map((block) =>
          block.type === "tool_use"
            ? {
                ...block,
                input: remaskAnthropicToolInput(block.input, contexts) as Record<string, unknown>,
              }
            : block,
        ),
      };
    }),
  };
}

/** Path of the free-text description in a tool_addition block that defines a tool */
const TOOL_ADDITION_DESCRIPTION_PATH = "tool.definition.description";

/**
 * Description of a tool defined inline by a tool_addition block.
 * Tool references carry only a name, so they have nothing to scan.
 */
function toolAdditionDescription(block: ContentBlock): string {
  if (block.type !== "tool_addition") return "";
  const { tool } = block;
  return tool.type === "tool_definition" ? (tool.definition.description ?? "") : "";
}

function withToolAdditionDescription(
  block: ToolAdditionBlock,
  description: string,
): ToolAdditionBlock {
  const { tool } = block;
  if (tool.type !== "tool_definition") return block;
  return { ...block, tool: { ...tool, definition: { ...tool.definition, description } } };
}

/**
 * Extract text from a single content block
 */
function extractBlockText(block: ContentBlock): string {
  if (block.type === "tool_addition") {
    return toolAdditionDescription(block);
  }
  if (block.type === "text") {
    return (block as TextBlock).text;
  }
  if (block.type === "thinking") {
    return (block as ThinkingBlock).thinking;
  }
  if (block.type === "redacted_thinking") {
    return "";
  }
  if (block.type === "tool_result") {
    const toolResult = block as ToolResultBlock;
    if (typeof toolResult.content === "string") {
      return toolResult.content;
    }
    if (Array.isArray(toolResult.content)) {
      return toolResult.content.map(extractBlockText).filter(Boolean).join("\n");
    }
  }
  return "";
}

/**
 * String leaves of a replayed tool_use input, in walk order. Remasking
 * only restores placeholders for values already known from this request,
 * so a value that appears first (or only) in the input would otherwise
 * be forwarded unscanned; the leaves are scanned under the tool role,
 * like tool_result content.
 */
function toolInputStringLeaves(value: unknown, leaves: string[] = []): string[] {
  if (typeof value === "string") {
    if (value) leaves.push(value);
  } else if (Array.isArray(value)) {
    for (const item of value) toolInputStringLeaves(item, leaves);
  } else if (value !== null && typeof value === "object") {
    for (const item of Object.values(value)) toolInputStringLeaves(item, leaves);
  }
  return leaves;
}

function withMaskedToolInputLeaves(
  value: unknown,
  masked: Map<number, string>,
  counter: { next: number },
): unknown {
  if (typeof value === "string") {
    if (!value) return value;
    const index = counter.next++;
    return masked.get(index) ?? value;
  }
  if (Array.isArray(value)) {
    return value.map((item) => withMaskedToolInputLeaves(item, masked, counter));
  }
  if (value !== null && typeof value === "object") {
    return Object.fromEntries(
      Object.entries(value).map(([key, item]) => [
        key,
        withMaskedToolInputLeaves(item, masked, counter),
      ]),
    );
  }
  return value;
}

/** Appends to the system prompt; a block list gets a new block so existing cache breakpoints still match. */
export function appendAnthropicSystemText(
  request: AnthropicRequest,
  text: string,
): AnthropicRequest {
  const system = Array.isArray(request.system)
    ? [...request.system, { type: "text" as const, text }]
    : [request.system, text].filter(Boolean).join("\n\n");
  return { ...request, system };
}

/**
 * Anthropic request extractor
 *
 * Extracts text from both system (messageIndex: -1) and messages.
 */
export const anthropicExtractor: RequestExtractor<AnthropicRequest, AnthropicResponse> = {
  extractTexts(request: AnthropicRequest): TextSpan[] {
    const spans: TextSpan[] = [];

    // Extract system text (messageIndex: -1)
    if (request.system) {
      if (typeof request.system === "string") {
        if (request.system) {
          spans.push({
            text: request.system,
            path: "system",
            messageIndex: SYSTEM_MESSAGE_INDEX,
            partIndex: 0,
            role: "system",
          });
        }
      } else if (Array.isArray(request.system)) {
        for (let partIdx = 0; partIdx < request.system.length; partIdx++) {
          const block = request.system[partIdx];
          const text = extractBlockText(block);
          if (text) {
            const pathSuffix =
              block.type === "text"
                ? "text"
                : block.type === "thinking"
                  ? "thinking"
                  : block.type === "tool_addition"
                    ? TOOL_ADDITION_DESCRIPTION_PATH
                    : null;
            if (pathSuffix) {
              spans.push({
                text,
                path: `system[${partIdx}].${pathSuffix}`,
                messageIndex: SYSTEM_MESSAGE_INDEX,
                partIndex: partIdx,
                role: "system",
              });
            }
          }
        }
      }
    }

    // Extract message text
    for (let msgIdx = 0; msgIdx < request.messages.length; msgIdx++) {
      const msg = request.messages[msgIdx];

      if (typeof msg.content === "string") {
        if (msg.content) {
          spans.push({
            text: msg.content,
            path: `messages[${msgIdx}].content`,
            messageIndex: msgIdx,
            partIndex: 0,
            role: msg.role,
          });
        }
      } else if (Array.isArray(msg.content)) {
        for (let partIdx = 0; partIdx < msg.content.length; partIdx++) {
          const block = msg.content[partIdx];

          if (block.type === "text") {
            const text = (block as TextBlock).text;
            if (text) {
              spans.push({
                text,
                path: `messages[${msgIdx}].content[${partIdx}].text`,
                messageIndex: msgIdx,
                partIndex: partIdx,
                role: msg.role,
              });
            }
          } else if (block.type === "thinking") {
            const text = (block as ThinkingBlock).thinking;
            if (text) {
              spans.push({
                text,
                path: `messages[${msgIdx}].content[${partIdx}].thinking`,
                messageIndex: msgIdx,
                partIndex: partIdx,
                role: msg.role,
              });
            }
          } else if (block.type === "tool_addition") {
            const text = toolAdditionDescription(block);
            if (text) {
              spans.push({
                text,
                path: `messages[${msgIdx}].content[${partIdx}].${TOOL_ADDITION_DESCRIPTION_PATH}`,
                messageIndex: msgIdx,
                partIndex: partIdx,
                role: msg.role,
              });
            }
          } else if (block.type === "tool_use") {
            toolInputStringLeaves((block as ToolUseBlock).input).forEach((text, leafIdx) => {
              spans.push({
                text,
                path: `messages[${msgIdx}].content[${partIdx}].input`,
                messageIndex: msgIdx,
                partIndex: partIdx,
                nestedPartIndex: leafIdx,
                role: "tool",
              });
            });
          } else if (block.type === "tool_result") {
            const toolResult = block as ToolResultBlock;
            if (typeof toolResult.content === "string") {
              if (toolResult.content) {
                spans.push({
                  text: toolResult.content,
                  path: `messages[${msgIdx}].content[${partIdx}].content`,
                  messageIndex: msgIdx,
                  partIndex: partIdx,
                  role: "tool",
                });
              }
            } else if (Array.isArray(toolResult.content)) {
              for (let nestedIdx = 0; nestedIdx < toolResult.content.length; nestedIdx++) {
                const nestedBlock = toolResult.content[nestedIdx];
                if (nestedBlock.type === "text") {
                  const text = (nestedBlock as TextBlock).text;
                  if (text) {
                    spans.push({
                      text,
                      path: `messages[${msgIdx}].content[${partIdx}].content[${nestedIdx}].text`,
                      messageIndex: msgIdx,
                      partIndex: partIdx,
                      nestedPartIndex: nestedIdx,
                      role: "tool",
                    });
                  }
                }
              }
            }
          }
        }
      }
    }

    return spans;
  },

  applyMasked(request: AnthropicRequest, maskedSpans: MaskedSpan[]): AnthropicRequest {
    // Separate system spans from message spans
    const systemSpans = maskedSpans.filter((s) => s.messageIndex === SYSTEM_MESSAGE_INDEX);
    const messageSpans = maskedSpans.filter((s) => s.messageIndex >= 0);

    // Apply system masking
    let maskedSystem = request.system;
    if (systemSpans.length > 0 && request.system) {
      if (typeof request.system === "string") {
        const span = systemSpans.find((s) => s.partIndex === 0);
        if (span) {
          maskedSystem = span.maskedText;
        }
      } else if (Array.isArray(request.system)) {
        maskedSystem = request.system.map((block, partIdx) => {
          const span = systemSpans.find((s) => s.partIndex === partIdx);
          if (!span) return block;

          if (block.type === "text") {
            return { ...block, text: span.maskedText };
          }
          if (block.type === "thinking") {
            return { ...block, thinking: span.maskedText };
          }
          if (block.type === "tool_addition") {
            return withToolAdditionDescription(block, span.maskedText);
          }
          return block;
        });
      }
    }

    // Apply message masking
    const maskedMessages = request.messages.map((msg, msgIdx) => {
      const msgSpans = messageSpans.filter((s) => s.messageIndex === msgIdx);
      if (msgSpans.length === 0) return msg;

      if (typeof msg.content === "string") {
        const span = msgSpans.find((s) => s.partIndex === 0);
        if (span) {
          return { ...msg, content: span.maskedText };
        }
        return msg;
      }

      if (Array.isArray(msg.content)) {
        const maskedContent = msg.content.map((block, partIdx) => {
          const partSpans = msgSpans.filter((s) => s.partIndex === partIdx);
          if (partSpans.length === 0) return block;

          if (block.type === "text") {
            const span = partSpans.find((s) => s.nestedPartIndex === undefined);
            if (span) return { ...block, text: span.maskedText };
          }
          if (block.type === "thinking") {
            const span = partSpans.find((s) => s.nestedPartIndex === undefined);
            if (span) return { ...block, thinking: span.maskedText };
          }
          if (block.type === "tool_addition") {
            const span = partSpans.find((s) => s.nestedPartIndex === undefined);
            if (span) return withToolAdditionDescription(block, span.maskedText);
          }
          if (block.type === "tool_use") {
            const masked = new Map(
              partSpans
                .filter((s) => s.nestedPartIndex !== undefined)
                .map((s) => [s.nestedPartIndex as number, s.maskedText]),
            );
            if (masked.size > 0) {
              return {
                ...block,
                input: withMaskedToolInputLeaves((block as ToolUseBlock).input, masked, {
                  next: 0,
                }) as Record<string, unknown>,
              };
            }
          }
          if (block.type === "tool_result") {
            const toolResult = block as ToolResultBlock;
            if (typeof toolResult.content === "string") {
              const span = partSpans.find((s) => s.nestedPartIndex === undefined);
              if (span) return { ...block, content: span.maskedText };
            }
            if (Array.isArray(toolResult.content)) {
              const maskedNestedContent = toolResult.content.map((nestedBlock, nestedIdx) => {
                const span = partSpans.find((s) => s.nestedPartIndex === nestedIdx);
                if (span && nestedBlock.type === "text") {
                  return { ...nestedBlock, text: span.maskedText };
                }
                return nestedBlock;
              });
              return { ...block, content: maskedNestedContent };
            }
          }
          return block;
        });
        return { ...msg, content: maskedContent };
      }

      return msg;
    });

    return { ...request, system: maskedSystem, messages: maskedMessages };
  },

  unmaskResponse(
    response: AnthropicResponse,
    context: PlaceholderContext,
    formatValue?: (original: string) => string,
  ): AnthropicResponse {
    return {
      ...response,
      content: response.content.map((block) => {
        if (block.type === "text") {
          return {
            ...block,
            text: restorePlaceholders((block as TextBlock).text, context, formatValue),
          };
        }
        if (block.type === "tool_use") {
          const toolUse = block as ToolUseBlock;
          return {
            ...toolUse,
            input: unmaskAnthropicToolInput(toolUse.input, context, formatValue) as Record<
              string,
              unknown
            >,
          };
        }
        return block;
      }),
    };
  },
};
