/**
 * A link's handle (ADR 0021; records infrastructure plan, piece 1): the two prefixes, the one pattern for both, and
 * how a handle is read from an address. No dependency, so the log redaction and every bundle can carry it.
 *
 * A handle opens its link, so it is handled as a credential wherever it is read.
 */

/** Every handle made before fixed collections: a single-record link, a Balance link, a trail link with no list. */
export const LINK_HANDLE_PREFIX = 'csh1_';
/** A link with a list. Its 52 characters are the list's fingerprint. */
export const LIST_HANDLE_PREFIX = 'csl1_';
export const LINK_HANDLE_PREFIXES = [LINK_HANDLE_PREFIX, LIST_HANDLE_PREFIX] as const;
export type LinkHandlePrefix = (typeof LINK_HANDLE_PREFIXES)[number];

/**
 * The one pattern for both prefixes: a handle as bindings, schemas and paths take it, either prefix and then
 * base64url characters, never a colon or a slash. Code that can import this does; a script that cannot carries
 * `LINK_HANDLE_PREFIX_SOURCE` as text, and a test holds each copy equal.
 */
export const LINK_HANDLE_PATTERN = /^cs[hl]1_[A-Za-z0-9_-]{1,80}$/;
/** Both prefixes as a pattern's source, for the searches that cut a whole handle out of text (logs, evidence, commits). */
export const LINK_HANDLE_PREFIX_SOURCE = 'cs[hl]1_';

/** The handle alphabet: RFC 4648 base32 in lowercase. */
export const LINK_HANDLE_ALPHABET = 'abcdefghijklmnopqrstuvwxyz234567';
const WHOLE_HANDLE = /^(csh1_|csl1_)([a-z2-7]{52})([a-z2-7]{4})$/;
const LIST_BODY = /^[a-z2-7]{51}[aq]$/;

export interface LinkHandlePartsV1 {
  handle: string;
  prefix: LinkHandlePrefix;
  /** The 52 characters: 32 random bytes under `csh1_`, a list's fingerprint under `csl1_`. */
  body: string;
  /** The API's keyed checksum. Never part of a fingerprint. */
  checksum: string;
}

/**
 * A handle as it is read from an address or a path: percent-decoded, trimmed and lowercased, and only then tested.
 * Null for text that does not decode.
 */
export function normalizeLinkHandleV1(text: unknown): string | null {
  if (typeof text !== 'string') return null;
  let decoded: string;
  try {
    decoded = decodeURIComponent(text);
  } catch {
    return null;
  }
  return decoded.trim().toLowerCase();
}

/**
 * A whole handle as PacSpace makes one, split into its parts; null for anything else. Under `csl1_` the 52nd
 * character is `a` or `q`: a SHA-256 fills 51 characters and one bit, so any other character names no list.
 * The caller normalizes first (`normalizeLinkHandleV1`).
 */
export function linkHandlePartsV1(handle: string): LinkHandlePartsV1 | null {
  const match = typeof handle === 'string' ? WHOLE_HANDLE.exec(handle) : null;
  if (!match) return null;
  const [, prefix, body, checksum] = match;
  if (prefix === LIST_HANDLE_PREFIX && !LIST_BODY.test(body)) return null;
  return { handle, prefix: prefix as LinkHandlePrefix, body, checksum };
}

/** Whether text that has been normalized starts as a link with a list does. The prefix alone, never the rest. */
export function hasListHandlePrefixV1(handle: unknown): boolean {
  return typeof handle === 'string' && handle.startsWith(LIST_HANDLE_PREFIX);
}
