import { resolve } from 'node:path';
import type { CliIo } from './cli';

/**
 * What `open` and a kept copy's check share: how a run ends early, small files, new files, and a link host's
 * answers read within a bound. Nothing here prints a handle, a code, a key or a session.
 */

/** W-L2g-15 */
export const hostUnreachableSentence = (host: string) => `The link could not be read from ${host}. Check the connection and run it again.`;
/** W-L2g-16 */
export const NO_KEY_SENTENCE = 'This link reveals fields, but it has no key after #. Ask the sender for the whole link.';
/** W-L2g-21 */
export const pathExistsSentence = (path: string) => `${path} already exists. Choose another path.`;
/** W-L2g-22 */
export const savedReportSentence = (path: string) => `Saved the report to ${path}. It opens in a browser without a network connection.`;

const LINE_MAX_BYTES = 8192;

/** Ends the run with this exit code, its sentence on stderr. */
export class OpenStop extends Error {
  constructor(
    message: string,
    readonly exitCode: 1 | 2 | 3,
  ) {
    super(message);
  }
}

/** The first line of a small file. */
export async function firstLineOf(io: CliIo, path: string): Promise<string> {
  let bytes: Uint8Array;
  try {
    bytes = await io.readBytes(resolve(path), LINE_MAX_BYTES);
  } catch (error) {
    throw new OpenStop(`The file could not be read: ${(error as Error).message}`, 2);
  }
  return new TextDecoder().decode(bytes).split(/\r?\n/)[0] ?? '';
}

/** A new file only its owner reads; an existing path is refused. */
export async function writeNew(io: CliIo, path: string, bytes: Uint8Array): Promise<void> {
  if (!io.writeNewFile) throw new OpenStop(`The file could not be written: ${path}`, 2);
  try {
    await io.writeNewFile(resolve(path), bytes, 0o600);
  } catch (error) {
    if ((error as { code?: unknown }).code === 'EEXIST') throw new OpenStop(pathExistsSentence(path), 2);
    throw new OpenStop(`The file could not be written: ${(error as Error).message}`, 2);
  }
}

/** Text from a host or a file with no control character, so none reaches the screen. */
export const withoutControls = (text: string) =>
  Array.from(text)
    .filter((ch) => ch.charCodeAt(0) >= 0x20 && ch.charCodeAt(0) !== 0x7f)
    .join('');

export const escapeHtml = (text: string) =>
  text.replace(/&/g, '&amp;').replace(/</g, '&lt;').replace(/>/g, '&gt;').replace(/"/g, '&quot;').replace(/'/g, '&#39;');

/** A refusal as a link host words it: its code, its sentence and the wait it names, from the body alone. */
export interface Refusal {
  code: string | null;
  message: string | null;
  retryAfterSeconds: number | null;
}

export function refusalOfBody(body: unknown): Refusal {
  const outer = (body ?? {}) as { code?: unknown; message?: unknown; retryAfterSeconds?: unknown; error?: { code?: unknown; message?: unknown; retryAfterSeconds?: unknown } };
  const code = outer.error?.code ?? outer.code;
  const message = outer.error?.message ?? outer.message;
  const wait = outer.error?.retryAfterSeconds ?? outer.retryAfterSeconds;
  return {
    code: typeof code === 'string' ? code : null,
    message: typeof message === 'string' ? withoutControls(message).trim() || null : null,
    retryAfterSeconds: typeof wait === 'number' && Number.isFinite(wait) && wait >= 0 ? wait : null,
  };
}

/** A refusal's own sentence and code, as the link host serves it; control characters dropped. */
export async function refusalOf(response: Response): Promise<Refusal> {
  try {
    return refusalOfBody(await response.json());
  } catch {
    return { code: null, message: null, retryAfterSeconds: null };
  }
}

/** An answer's body, read no further than `max` bytes. Null when it is longer, or says it is. */
export async function bodyWithin(response: Response, max: number): Promise<Uint8Array | null> {
  const declared = Number(response.headers.get('content-length'));
  if (Number.isFinite(declared) && declared > max) {
    await response.body?.cancel().catch(() => undefined);
    return null;
  }
  if (!response.body) return new Uint8Array(0);
  const reader = response.body.getReader();
  const chunks: Uint8Array[] = [];
  let total = 0;
  for (;;) {
    const { done, value } = await reader.read();
    if (done) break;
    total += value.length;
    if (total > max) {
      await reader.cancel().catch(() => undefined);
      return null;
    }
    chunks.push(value);
  }
  const bytes = new Uint8Array(total);
  let at = 0;
  for (const chunk of chunks) {
    bytes.set(chunk, at);
    at += chunk.length;
  }
  return bytes;
}

/** `Retry-After` as seconds, from the header or the body; null when neither names a wait. */
export function retryAfterSecondsOf(response: Response, refusal: Refusal): number | null {
  const header = response.headers.get('retry-after');
  if (header !== null && /^\d{1,6}$/.test(header.trim())) return Number(header.trim());
  return refusal.retryAfterSeconds;
}
