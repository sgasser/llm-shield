import type { SecretsDetectionConfig } from "../config";
import type { RequestExtractor, TextSpan } from "../masking/types";
import { patternDetectors } from "./patterns";
import type {
  MessageSecretsResult,
  SecretLocation,
  SecretsDetectionResult,
  SecretsMatch,
} from "./patterns/types";

export type {
  MessageSecretsResult,
  SecretLocation,
} from "./patterns/types";

// Scans private keys, API keys, tokens, env secrets, and connection strings.
// Respects max_scan_chars to cap regex work on large prompts.
export function detectSecrets(
  text: string,
  config: SecretsDetectionConfig,
): SecretsDetectionResult {
  if (!config.enabled) {
    return { detected: false, matches: [] };
  }

  // Apply max_scan_chars limit
  const textToScan = config.max_scan_chars > 0 ? text.slice(0, config.max_scan_chars) : text;

  // Track which entities to detect based on config
  const enabledTypes = new Set(config.entities);

  // Aggregate results from all pattern detectors
  const allMatches: SecretsMatch[] = [];
  const allLocations: SecretLocation[] = [];

  for (const detector of patternDetectors) {
    // Skip detectors that don't handle any enabled types
    const hasEnabledPattern = detector.patterns.some((p) => enabledTypes.has(p));
    if (!hasEnabledPattern) continue;

    const result = detector.detect(textToScan, enabledTypes);
    allMatches.push(...result.matches);
    if (result.locations) {
      allLocations.push(...result.locations);
    }
  }

  // Sort locations by start position (descending) for safe replacement
  allLocations.sort((a, b) => b.start - a.start);

  return {
    detected: allMatches.length > 0,
    matches: allMatches,
    locations: allLocations.length > 0 ? allLocations : undefined,
  };
}

export function detectSecretsInRequest<TRequest, TResponse>(
  request: TRequest,
  config: SecretsDetectionConfig,
  extractor: RequestExtractor<TRequest, TResponse>,
): MessageSecretsResult {
  const spans = extractor.extractTexts(request);
  return detectSecretsInSpans(spans, config);
}

export function detectSecretsInSpans(
  spans: TextSpan[],
  config: SecretsDetectionConfig,
): MessageSecretsResult {
  if (!config.enabled) {
    return {
      detected: false,
      matches: [],
      spanLocations: spans.map(() => []),
    };
  }

  // Detect secrets in each span
  const scanRoles = new Set(config.scan_roles);

  const matchCounts = new Map<string, number>();
  const spanLocations: SecretLocation[][] = spans.map((span) => {
    if (!span.alwaysScan && (!span.role || !scanRoles.has(span.role))) {
      return [];
    }
    const result = detectSecrets(span.text, config);
    for (const match of result.matches) {
      matchCounts.set(match.type, (matchCounts.get(match.type) || 0) + match.count);
    }
    return result.locations || [];
  });

  // Build matches array
  const allMatches: SecretsMatch[] = [];
  for (const [type, count] of matchCounts) {
    allMatches.push({ type: type as SecretLocation["type"], count });
  }

  const hasLocations = spanLocations.some((locs) => locs.length > 0);

  return {
    detected: hasLocations,
    matches: allMatches,
    spanLocations,
  };
}
