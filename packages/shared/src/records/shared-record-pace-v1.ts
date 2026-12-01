/**
 * The pace of the check of a link with a list (ADR 0021; spec `docs/spec/records/shared-record-check-v1.md`,
 * section 7). `checkSharedRecordV1` makes no request of its own: its readers do, several records at once, as fast
 * as the source answers. A public source limits how often one address may ask, and a limited record ends as not
 * checked. So every reader of a run is given its `fetch` through here.
 *
 * The count of records in flight bounds how many requests are open. It does not bound how many start in a second:
 * that follows how fast the source answers. Measured on the public testnet mirror, the same count was under the
 * source's limit in one hour and over it in the next (`docs/release/records-infrastructure-s3-one-check.md`).
 */

/**
 * The most requests a second a run starts to one source: half of the 50 a second the public mainnet mirror allows
 * one address, since one address is often several readers.
 */
export const SHARED_RECORD_CHECK_SOURCE_PACE_V1 = 25;

export interface SharedRecordPaceOptionsV1 {
  /** Requests a second to one origin. `SHARED_RECORD_CHECK_SOURCE_PACE_V1` unless given. */
  perSecond?: number;
  /** The pace's clock, milliseconds. A test seam. */
  now?: () => number;
  /** The pace's wait. A test seam. */
  sleep?: (ms: number) => Promise<void>;
}

const originOf = (input: RequestInfo | URL): string => {
  try {
    return new URL(typeof input === 'string' ? input : input instanceof URL ? input.href : input.url).origin;
  } catch {
    // An address that names no origin shares one pace with every other such address.
    return '';
  }
};

const cutOff = (signal: AbortSignal): unknown => signal.reason ?? new DOMException('This operation was aborted', 'AbortError');

/** `wait`, ended at once with the signal's own reason when the signal is cut off first. */
function unlessCutOff(wait: Promise<void>, signal: AbortSignal | null | undefined): Promise<void> {
  if (!signal) return wait;
  if (signal.aborted) return Promise.reject(cutOff(signal));
  return new Promise<void>((resolve, reject) => {
    const onAbort = () => reject(cutOff(signal));
    signal.addEventListener('abort', onAbort, { once: true });
    wait.then(resolve, reject).finally(() => signal.removeEventListener('abort', onAbort));
  });
}

/**
 * `fetchImpl` behind the check's pace. Requests to one origin start no closer together than the pace allows, in
 * the order they were asked, whichever reader or record asked: the first at once, each one after it a full gap
 * after the one before. Origins are paced apart from each other.
 *
 * Give every reader of a run the same one. A request waits its turn inside its caller's own timeout. One cut off
 * while it waits is not sent, and its turn is not given to another; one already cut off when it is asked takes no
 * turn.
 */
export function sharedRecordPacedFetchV1(fetchImpl: typeof fetch = fetch, options: SharedRecordPaceOptionsV1 = {}): typeof fetch {
  const perSecond = options.perSecond ?? SHARED_RECORD_CHECK_SOURCE_PACE_V1;
  if (!Number.isFinite(perSecond) || perSecond <= 0) throw new RangeError('a pace is a number of requests a second above zero');
  const gap = 1000 / perSecond;
  const now = options.now ?? Date.now;
  const sleep = options.sleep ?? ((ms: number) => new Promise<void>((resolve) => setTimeout(resolve, ms)));
  /** For each origin, when its next request may start. */
  const turns = new Map<string, number>();
  /** The clock's last reading. */
  let read = -Infinity;
  const paced = async (input: RequestInfo | URL, init?: RequestInit): Promise<Response> => {
    if (init?.signal?.aborted) throw cutOff(init.signal);
    const origin = originOf(input);
    const at = now();
    // A machine's clock can be set back in the middle of a run. The turns move back with it, so no request waits
    // for a time the clock no longer reaches within the request's own timeout.
    if (at < read) for (const [key, owed] of turns) turns.set(key, owed - (read - at));
    read = at;
    const turn = Math.max(at, turns.get(origin) ?? -Infinity);
    turns.set(origin, turn + gap);
    if (turn > at) await unlessCutOff(sleep(turn - at), init?.signal);
    return fetchImpl(input, init);
  };
  return paced as typeof fetch;
}
