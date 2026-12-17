import type { MiddlewareHandler } from "hono";

// Bun's default idle timeout; src/index.ts passes it to Bun.serve so both stay in step.
export const IDLE_TIMEOUT_SECONDS = 10;

type IdleTimeoutEnv = {
  Bindings: { timeout?: (request: Request, seconds: number) => void } | undefined;
};

// LLM streams can pause longer than the idle timeout; server.request_timeout limits upstream calls instead.
export const disableIdleTimeoutWhileStreaming: MiddlewareHandler<IdleTimeoutEnv> = async (
  c,
  next,
) => {
  await next();

  const server = c.env;
  const isStream = c.res.headers.get("content-type")?.includes("text/event-stream");
  if (!server?.timeout || !isStream) return;
  const body = c.res.body;
  if (!body) return;

  const request = c.req.raw;
  server.timeout(request, 0);
  // Restoring the timeout when the stream ends lets an idle keep-alive connection close again.
  const restoreAtEnd = new TransformStream({
    flush: () => server.timeout?.(request, IDLE_TIMEOUT_SECONDS),
  });
  c.res = new Response(body.pipeThrough(restoreAtEnd), c.res);
};
