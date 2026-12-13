import type { FastifyInstance } from 'fastify';
import { getFlightRecorder } from '@codepulse-oss/core';

export function registerFlightRecorderHooks(app: FastifyInstance): void {
  app.addHook('onResponse', async (request, reply) => {
    const rawPath = request.url.split('?')[0] ?? request.url;
    if (
      !rawPath.startsWith('/api/') ||
      rawPath.startsWith('/api/telemetry/flight-recorder') ||
      rawPath === '/api/telemetry/events'
    ) {
      return;
    }
    const startMs = (request as unknown as { __cpStartMs?: number }).__cpStartMs;
    const durationMs = typeof startMs === 'number' ? Math.max(0, Math.round(performance.now() - startMs)) : undefined;
    const statusCode = reply.statusCode;
    const level = statusCode >= 500 ? 'error' : statusCode >= 400 ? 'warn' : 'info';
    getFlightRecorder().record({
      level,
      source: 'api',
      event: `${request.method.toUpperCase()} ${rawPath}`,
      message: `${request.method.toUpperCase()} ${rawPath} -> ${statusCode}`,
      statusCode,
      durationMs
    });
  });

  app.addHook('onError', async (request, _reply, error) => {
    const rawPath = request.url.split('?')[0] ?? request.url;
    getFlightRecorder().record({
      level: 'error',
      source: 'api',
      event: 'API_ERROR',
      message: `${request.method.toUpperCase()} ${rawPath}: ${(error as Error).message}`
    });
  });
}
