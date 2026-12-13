import { createParser, type EventSourceMessage } from 'eventsource-parser';

export interface DecodedSseEvent {
  event?: string;
  id?: string;
  data: string;
}

/**
 * Consume any UTF-8 SSE `ReadableStream<Uint8Array>` using `eventsource-parser`,
 * safely preserving multi-byte UTF-8 sequences and event frames across chunk splits.
 */
export async function* streamSseEvents(
  body: ReadableStream<Uint8Array>,
  options: { signal?: AbortSignal } = {}
): AsyncGenerator<DecodedSseEvent, void, void> {
  const queue: DecodedSseEvent[] = [];
  const parser = createParser({
    onEvent: (msg: EventSourceMessage) => {
      queue.push({
        ...(msg.event ? { event: msg.event } : {}),
        ...(msg.id ? { id: msg.id } : {}),
        data: msg.data
      });
    }
  });

  const decoder = new TextDecoder('utf-8');
  const reader = body.getReader();
  const onAbort = () => {
    void reader.cancel().catch(() => undefined);
  };

  if (options.signal) {
    if (options.signal.aborted) {
      await reader.cancel().catch(() => undefined);
      return;
    }
    options.signal.addEventListener('abort', onAbort, { once: true });
  }

  try {
    while (true) {
      if (options.signal?.aborted) break;
      const { value, done } = await reader.read();
      if (done) break;
      if (value) {
        parser.feed(decoder.decode(value, { stream: true }));
        while (queue.length > 0) {
          yield queue.shift()!;
        }
      }
    }
    const tail = decoder.decode();
    if (tail) parser.feed(tail);
    while (queue.length > 0) {
      yield queue.shift()!;
    }
  } finally {
    options.signal?.removeEventListener('abort', onAbort);
    reader.releaseLock();
  }
}
