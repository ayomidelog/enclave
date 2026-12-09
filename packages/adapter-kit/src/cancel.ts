/**
 * Bridge an AbortSignal onto a task with its own cancellation path. When the
 * signal fires, `onAbort` runs (an operation cancel, a stream close) and the
 * returned promise rejects with the signal's reason.
 */
export function withAbort<T>(
  task: Promise<T>,
  signal: AbortSignal,
  onAbort: () => Promise<unknown> | unknown,
): Promise<T> {
  if (signal.aborted) {
    return Promise.resolve()
      .then(() => onAbort())
      .then(() => Promise.reject(signal.reason));
  }
  let cleanup = (): void => undefined;
  const aborted = new Promise<never>((_, reject) => {
    const onFire = (): void => {
      cleanup();
      void Promise.resolve()
        .then(() => onAbort())
        .then(
          () => reject(signal.reason),
          () => reject(signal.reason),
        );
    };
    signal.addEventListener("abort", onFire, { once: true });
    cleanup = (): void => signal.removeEventListener("abort", onFire);
  });
  const settled = task.then(
    (value: T): T => {
      cleanup();
      return value;
    },
    (error: unknown): T => {
      cleanup();
      throw error;
    },
  );
  return Promise.race([settled, aborted]);
}

export function throwIfAborted(signal: AbortSignal): void {
  if (signal.aborted) {
    throw signal.reason;
  }
}
