import type { MaskingConfig } from "../config";
import type { RestoreContexts } from "./restorer";

export const PLACEHOLDER_INSTRUCTION =
  "This conversation contains placeholders in the form [[TYPE_NUMBER]] that stand for private data. When you refer to that data, copy the placeholder exactly as written, including both pairs of square brackets. Never shorten, reformat, translate or invent placeholders.";

/** Adds the placeholder note to a masked request when `masking.placeholder_instruction` is on. */
export function addPlaceholderInstruction<TRequest>(
  request: TRequest,
  appendSystemText: (request: TRequest, text: string) => TRequest,
  config: MaskingConfig,
  contexts: RestoreContexts,
): TRequest {
  if (!config.placeholder_instruction) return request;

  const hasPlaceholders = [contexts.piiContext, contexts.secretsContext].some(
    (context) => context && Object.keys(context.mapping).length > 0,
  );
  return hasPlaceholders ? appendSystemText(request, PLACEHOLDER_INSTRUCTION) : request;
}
