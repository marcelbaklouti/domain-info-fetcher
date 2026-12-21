interface CacheEntry<Value> {
  value: Value;
  expiresAt: number;
}

export class TtlCache<Value> {
  private readonly entries = new Map<string, CacheEntry<Value>>();

  constructor(private readonly maximumEntries: number) {}

  get(key: string, now: number = Date.now()): Value | undefined {
    const entry = this.entries.get(key);
    if (entry === undefined) {
      return undefined;
    }
    if (entry.expiresAt <= now) {
      this.entries.delete(key);
      return undefined;
    }
    return entry.value;
  }

  set(key: string, value: Value, timeToLive: number, now: number = Date.now()): void {
    this.entries.delete(key);
    while (this.entries.size >= this.maximumEntries) {
      const oldestKey = this.entries.keys().next().value;
      if (oldestKey === undefined) {
        break;
      }
      this.entries.delete(oldestKey);
    }
    this.entries.set(key, { value, expiresAt: now + timeToLive });
  }

  clear(): void {
    this.entries.clear();
  }

  get size(): number {
    return this.entries.size;
  }
}
