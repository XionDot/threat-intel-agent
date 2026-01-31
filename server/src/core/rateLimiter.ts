/**
 * Rate limiter for external API calls
 * Prevents hitting rate limits on threat intel sources
 */

interface RateLimitConfig {
  requests: number;
  windowMs: number;
}

interface RateLimitState {
  timestamps: number[];
}

class RateLimiter {
  private state: Map<string, RateLimitState> = new Map();

  /**
   * Acquire permission to make a request
   * Waits if rate limit would be exceeded
   */
  async acquire(key: string, config: RateLimitConfig): Promise<void> {
    const now = Date.now();
    let state = this.state.get(key);

    if (!state) {
      state = { timestamps: [] };
      this.state.set(key, state);
    }

    // Remove expired timestamps
    state.timestamps = state.timestamps.filter(
      (t) => now - t < config.windowMs
    );

    // Check if we're at the limit
    if (state.timestamps.length >= config.requests) {
      const oldestTimestamp = state.timestamps[0];
      const waitTime = config.windowMs - (now - oldestTimestamp);

      if (waitTime > 0) {
        await this.sleep(waitTime);
        // Recursively try again after waiting
        return this.acquire(key, config);
      }
    }

    // Record this request
    state.timestamps.push(now);
  }

  /**
   * Check if a request can be made without waiting
   */
  canAcquire(key: string, config: RateLimitConfig): boolean {
    const now = Date.now();
    const state = this.state.get(key);

    if (!state) return true;

    const validTimestamps = state.timestamps.filter(
      (t) => now - t < config.windowMs
    );

    return validTimestamps.length < config.requests;
  }

  /**
   * Get time until next available slot (ms)
   */
  getWaitTime(key: string, config: RateLimitConfig): number {
    const now = Date.now();
    const state = this.state.get(key);

    if (!state || state.timestamps.length < config.requests) {
      return 0;
    }

    const validTimestamps = state.timestamps.filter(
      (t) => now - t < config.windowMs
    );

    if (validTimestamps.length < config.requests) {
      return 0;
    }

    const oldestTimestamp = validTimestamps[0];
    return Math.max(0, config.windowMs - (now - oldestTimestamp));
  }

  /**
   * Clear rate limit state for a key
   */
  clear(key: string): void {
    this.state.delete(key);
  }

  /**
   * Clear all rate limit state
   */
  clearAll(): void {
    this.state.clear();
  }

  private sleep(ms: number): Promise<void> {
    return new Promise((resolve) => setTimeout(resolve, ms));
  }
}

// Singleton instance
export const rateLimiter = new RateLimiter();

// Helper for plugin-specific rate limiting
export async function withRateLimit<T>(
  pluginId: string,
  config: RateLimitConfig | undefined,
  fn: () => Promise<T>
): Promise<T> {
  if (config) {
    await rateLimiter.acquire(pluginId, config);
  }
  return fn();
}
