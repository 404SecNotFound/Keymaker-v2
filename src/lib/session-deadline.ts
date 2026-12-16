// A backwards wall-clock correction must not extend the timeout. Keep
// wall time too, since the monotonic clock may pause during device sleep.
export type Deadline = { wall: number; monotonic: number };

export function deadlineAfter(ms: number): Deadline {
  return { wall: Date.now() + ms, monotonic: performance.now() + ms };
}

export function remainingMs(deadline: Deadline): number {
  return Math.min(deadline.wall - Date.now(), deadline.monotonic - performance.now());
}
