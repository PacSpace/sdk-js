/**
 * A link as a fixed collection of records (ADR 0021; records infrastructure plan, piece 1): the canonical form of a
 * link's reveal terms, the list a link shares, the list's digest, and the 52 characters of a `csl1_` handle
 * (`link-handle-v1.ts`), which are that list's fingerprint.
 *
 * The form, the API, the page and the checker call these functions, and the vectors in
 * `__vectors__/shared-record-list-v1.json` pin every byte, so no two of them can form a list another way. Nothing
 * here is made with a key: anyone holding the terms, the rows and the salt computes the same 52 characters, and no
 * one can put another list under them. The handle's last 4 characters are the API's keyed checksum and are not part
 * of the fingerprint; only the API tests them.
 */
import { ethers } from 'ethers';
import { LINK_HANDLE_ALPHABET, LIST_HANDLE_PREFIX, linkHandlePartsV1 } from './link-handle-v1';

// ------------------------------------------------------------------ reveal terms

export type SharedRecordRevealModeV1 = 'seals' | 'fields' | 'all';

/** A link's reveal terms in their one canonical form. */
export interface SharedRecordRevealTermsV1 {
  mode: SharedRecordRevealModeV1;
  /** Kept only for `fields`: sorted and distinct. Empty otherwise. */
  fields: string[];
  /** Times of day: on for `all`, off for `seals`, as chosen for `fields`. */
  time: boolean;
}

export const SHARED_RECORD_REVEAL_FIELDS_MAX_V1 = 32;
const FIELD_POINTER = /^\/[A-Za-z][A-Za-z0-9_]{0,63}$/;
const MODES: readonly SharedRecordRevealModeV1[] = ['seals', 'fields', 'all'];

export type SharedRecordListErrorCode = 'SHARED_RECORD_TERMS_INVALID' | 'SHARED_RECORD_LIST_INVALID' | 'SHARED_RECORD_SALT_INVALID';

export class SharedRecordListError extends Error {
  constructor(readonly code: SharedRecordListErrorCode) {
    super(code);
    this.name = 'SharedRecordListError';
  }
}

const isPlain = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
const hasExactly = (v: Record<string, unknown>, keys: readonly string[]) => Object.keys(v).length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(v, k));

/**
 * The canonical form of what a share form chose, the API's rule (`checkTerms`): fields are kept only for chosen
 * fields, sorted and distinct; times of day are on for every field, off for fingerprints only, and as chosen
 * otherwise. This gives the form only. What a link may reveal is still the API's to refuse.
 */
export function canonicalRevealTermsV1(chosen: { mode?: unknown; fields?: unknown; time?: unknown }): SharedRecordRevealTermsV1 {
  const mode = chosen?.mode === undefined ? 'seals' : chosen.mode;
  if (!MODES.includes(mode as SharedRecordRevealModeV1)) throw new SharedRecordListError('SHARED_RECORD_TERMS_INVALID');
  if (mode !== 'fields') return { mode: mode as SharedRecordRevealModeV1, fields: [], time: mode === 'all' };
  const raw = chosen.fields === undefined || chosen.fields === null ? [] : chosen.fields;
  if (!Array.isArray(raw) || raw.some((f) => typeof f !== 'string' || !FIELD_POINTER.test(f))) throw new SharedRecordListError('SHARED_RECORD_TERMS_INVALID');
  const fields = [...new Set(raw as string[])].sort();
  if (fields.length > SHARED_RECORD_REVEAL_FIELDS_MAX_V1) throw new SharedRecordListError('SHARED_RECORD_TERMS_INVALID');
  return { mode: 'fields', fields, time: chosen.time === true };
}

/**
 * Whether served terms are already in the canonical form. A check never re-forms served terms: terms in any other
 * form fail, so two servings that would form alike can never stand for one fingerprint.
 */
export function isCanonicalRevealTermsV1(terms: unknown): terms is SharedRecordRevealTermsV1 {
  if (!isPlain(terms) || !hasExactly(terms, ['mode', 'fields', 'time'])) return false;
  const { mode, fields, time } = terms;
  if (!MODES.includes(mode as SharedRecordRevealModeV1) || typeof time !== 'boolean' || !Array.isArray(fields)) return false;
  if (mode === 'seals') return fields.length === 0 && time === false;
  if (mode === 'all') return fields.length === 0 && time === true;
  if (fields.length > SHARED_RECORD_REVEAL_FIELDS_MAX_V1) return false;
  return fields.every((f, i) => typeof f === 'string' && FIELD_POINTER.test(f) && (i === 0 || (fields[i - 1] as string) < f));
}

/** Whether a link with these terms reveals fields: any mode but fingerprints only. */
export function revealsFieldsV1(terms: Pick<SharedRecordRevealTermsV1, 'mode'>): boolean {
  return terms.mode !== 'seals';
}

// ------------------------------------------------------------------ the list

/** A list holds 1 to this many rows. */
export const SHARED_RECORD_LIST_MAX_V1 = 200;

/**
 * One record on a link: where it is committed and what it closed on. None of these changes after the close.
 * `lastSeal` is the 160-bit seal tag, the width the proof layer's own word carries.
 */
export interface SharedRecordListRowV1 {
  number: number;
  recordKey: string;
  chainId: number;
  contractAddress: string;
  lastSeq: number;
  lastSeal: string;
}

const ROW_KEYS = ['number', 'recordKey', 'chainId', 'contractAddress', 'lastSeq', 'lastSeal'] as const;
const HEX_32 = /^0x[0-9a-f]{64}$/;
const HEX_20 = /^0x[0-9a-f]{40}$/;
const HEX_64_BARE = /^[0-9a-f]{64}$/;
const UINT32_MAX = 0xffffffff;
const isUint = (v: unknown, max: number): v is number => Number.isSafeInteger(v) && (v as number) >= 0 && (v as number) <= max;

/**
 * A list as it is read anywhere: 1 to 200 rows, each with exactly its six fields in lowercase hex, numbers strictly
 * ascending and record keys distinct. Anything else is refused, never repaired.
 */
export function readSharedRecordListV1(rows: unknown): SharedRecordListRowV1[] {
  const refuse = () => new SharedRecordListError('SHARED_RECORD_LIST_INVALID');
  if (!Array.isArray(rows) || rows.length < 1 || rows.length > SHARED_RECORD_LIST_MAX_V1) throw refuse();
  const keys = new Set<string>();
  let last = 0;
  return rows.map((row) => {
    if (!isPlain(row) || !hasExactly(row, ROW_KEYS)) throw refuse();
    const { number, recordKey, chainId, contractAddress, lastSeq, lastSeal } = row;
    if (!isUint(number, UINT32_MAX) || number <= last) throw refuse();
    if (typeof recordKey !== 'string' || !HEX_32.test(recordKey) || keys.has(recordKey)) throw refuse();
    if (!isUint(chainId, Number.MAX_SAFE_INTEGER) || chainId < 1) throw refuse();
    if (typeof contractAddress !== 'string' || !HEX_20.test(contractAddress)) throw refuse();
    if (!isUint(lastSeq, UINT32_MAX)) throw refuse();
    if (typeof lastSeal !== 'string' || !HEX_20.test(lastSeal)) throw refuse();
    last = number;
    keys.add(recordKey);
    return { number, recordKey, chainId, contractAddress, lastSeq, lastSeal };
  });
}

// ------------------------------------------------------------------ the fingerprint

export const SHARED_RECORD_LIST_LABEL_V1 = 'pacspace:shared-record-list:v1';
export const SHARED_RECORD_HANDLE_LABEL_V1 = 'pacspace:shared-record-handle:v1';
/** A row's width in the canonical form: 4 + 32 + 8 + 20 + 4 + 20 bytes. */
export const SHARED_RECORD_LIST_ROW_BYTES_V1 = 88;
const MODE_BYTE: Record<SharedRecordRevealModeV1, number> = { seals: 0, fields: 1, all: 2 };

const utf8 = (text: string) => ethers.toUtf8Bytes(text);
const uint = (value: number, bytes: number) => ethers.getBytes(ethers.toBeHex(BigInt(value), bytes));

/**
 * The canonical form a list's digest is taken over: the label and a zero byte; the terms (one byte for the mode,
 * one for times of day, the field count in two bytes, then each field as two bytes of length and its UTF-8 text);
 * the row count in two bytes; then each row in number order as 88 fixed-width bytes (number, record key, chain id,
 * contract address, last seq, last seal). Every integer is big-endian.
 */
export function sharedRecordListBytesV1(terms: unknown, rows: unknown): Uint8Array {
  if (!isCanonicalRevealTermsV1(terms)) throw new SharedRecordListError('SHARED_RECORD_TERMS_INVALID');
  const list = readSharedRecordListV1(rows);
  const parts: Uint8Array[] = [utf8(SHARED_RECORD_LIST_LABEL_V1), Uint8Array.of(0), Uint8Array.of(MODE_BYTE[terms.mode], terms.time ? 1 : 0), uint(terms.fields.length, 2)];
  for (const field of terms.fields) {
    const text = utf8(field);
    parts.push(uint(text.length, 2), text);
  }
  parts.push(uint(list.length, 2));
  for (const row of list) {
    parts.push(uint(row.number, 4), ethers.getBytes(row.recordKey), uint(row.chainId, 8), ethers.getBytes(row.contractAddress), uint(row.lastSeq, 4), ethers.getBytes(row.lastSeal));
  }
  return ethers.getBytes(ethers.concat(parts));
}

/** The list's digest, 64 lowercase hex: the SHA-256 of its canonical form. */
export function sharedRecordListDigestV1(terms: unknown, rows: unknown): string {
  return ethers.sha256(sharedRecordListBytesV1(terms, rows)).slice(2);
}

function base32(bytes: Uint8Array): string {
  let bits = 0;
  let value = 0;
  let out = '';
  for (const byte of bytes) {
    value = ((value << 8) | byte) & 0xffff;
    bits += 8;
    while (bits >= 5) {
      out += LINK_HANDLE_ALPHABET[(value >>> (bits - 5)) & 31];
      bits -= 5;
    }
  }
  if (bits > 0) out += LINK_HANDLE_ALPHABET[(value << (5 - bits)) & 31];
  return out;
}

/**
 * The 52 characters of a `csl1_` handle: the SHA-256 of the second label, a zero byte, the list's digest and the
 * link's 32-byte salt, in the handle alphabet. The salt keeps the address as hard to guess as a random one, since
 * a list alone could be worked out by anyone who knows the records, and lets two links share the same records.
 */
export function sharedRecordHandleBodyV1(listDigest: string, salt: string): string {
  if (typeof listDigest !== 'string' || !HEX_64_BARE.test(listDigest)) throw new SharedRecordListError('SHARED_RECORD_LIST_INVALID');
  if (typeof salt !== 'string' || !HEX_64_BARE.test(salt)) throw new SharedRecordListError('SHARED_RECORD_SALT_INVALID');
  const digest = ethers.sha256(ethers.concat([utf8(SHARED_RECORD_HANDLE_LABEL_V1), Uint8Array.of(0), ethers.getBytes(`0x${listDigest}`), ethers.getBytes(`0x${salt}`)]));
  return base32(ethers.getBytes(digest));
}

export interface SharedRecordListV1 {
  reveal: SharedRecordRevealTermsV1;
  /** 32 bytes as 64 lowercase hex. Served only after the code. */
  salt: string;
  rows: SharedRecordListRowV1[];
}

/** A list's digest and the 52 characters its handle carries. Refuses terms, rows or a salt in any other form. */
export function sharedRecordListFingerprintV1(list: { reveal: unknown; salt: unknown; rows: unknown }): { digest: string; body: string } {
  const digest = sharedRecordListDigestV1(list.reveal, list.rows);
  return { digest, body: sharedRecordHandleBodyV1(digest, list.salt as string) };
}

/**
 * Whether a handle is this list's fingerprint: a whole `csl1_` handle whose 52 characters, compared as text, are the
 * ones the terms, the rows and the salt give. False for any other handle and for a list in any other form; never
 * throws. The checksum is not read.
 */
export function sharedRecordHandleNamesListV1(handle: string, list: { reveal: unknown; salt: unknown; rows: unknown }): boolean {
  const parts = linkHandlePartsV1(handle);
  if (!parts || parts.prefix !== LIST_HANDLE_PREFIX) return false;
  try {
    return sharedRecordListFingerprintV1(list).body === parts.body;
  } catch {
    return false;
  }
}
