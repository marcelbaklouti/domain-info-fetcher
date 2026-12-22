import { setTimeout as delay } from 'node:timers/promises';
import { DomainInfoError, isTransientError } from './errors.js';

export function throwIfAborted(signal: AbortSignal | undefined): void {
  if (signal?.aborted === true) {
    throw new DomainInfoError('ABORTED', 'The operation was aborted', { cause: signal.reason });
  }
}

export function combineSignals(signal: AbortSignal | undefined, timeout: number): AbortSignal {
  const timeoutSignal = AbortSignal.timeout(timeout);
  return signal === undefined ? timeoutSignal : AbortSignal.any([signal, timeoutSignal]);
}

export interface RetryOptions {
  retries: number;
  retryDelay: number;
  signal: AbortSignal | undefined;
}

export async function withRetry<Result>(
  operation: () => Promise<Result>,
  options: RetryOptions
): Promise<Result> {
  let attempt = 0;
  for (;;) {
    throwIfAborted(options.signal);
    try {
      return await operation();
    } catch (error) {
      if (attempt >= options.retries || !isTransientError(error)) {
        throw error;
      }
      const backoff = options.retryDelay * 2 ** attempt;
      const jitter = Math.random() * options.retryDelay;
      attempt += 1;
      try {
        await delay(backoff + jitter, undefined, { signal: options.signal });
      } catch {
        throwIfAborted(options.signal);
      }
    }
  }
}

export async function mapWithConcurrency<Item, Result>(
  items: readonly Item[],
  concurrency: number,
  worker: (item: Item, index: number) => Promise<Result>
): Promise<Result[]> {
  const results = new Array<Result>(items.length);
  let nextIndex = 0;
  const runWorker = async (): Promise<void> => {
    for (;;) {
      const currentIndex = nextIndex;
      nextIndex += 1;
      if (currentIndex >= items.length) {
        return;
      }
      results[currentIndex] = await worker(items[currentIndex] as Item, currentIndex);
    }
  };
  const workerCount = Math.max(1, Math.min(concurrency, items.length));
  await Promise.all(Array.from({ length: workerCount }, runWorker));
  return results;
}
