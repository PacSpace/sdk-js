/**
 * `shared-record-copy/v1` (ADR 0021; records infrastructure plan, piece 3; spec
 * `docs/spec/records/shared-record-copy-v1.md`): what a reader keeps of a link with a list, written the same by the
 * Shared Record page and by the checker, so a check can be run again later with nothing asked of PacSpace.
 *
 * It holds what the link served: the first page with every page's records, the list, each record's seal history
 * and, where the fields were opened, each record's revealed fields in clear with what is needed to match them to
 * their seals. It holds revealed fields in clear, and says so in `fields`.
 *
 * It never holds the key after `#`, the code, the handle or the bare salt. The salt is kept masked with a hash of
 * the handle's 52 characters: the copy alone does not lead to the handle, and the address given again unmasks the
 * salt, so the list can be held to that address as it was the first time.
 */
import { ethers } from 'ethers';
import { canonicalizeJcs } from '../proof/jcs';
import type { RecordDisclosure } from '../records-crypto/record-disclosure-v1';
import { LIST_HANDLE_PREFIX, linkHandlePartsV1 } from './link-handle-v1';
import { RECORD_SEAL_HISTORY_SCHEMA_V1, type RecordSealHistoryV1 } from './record-seal-history-v1';
import { SharedRecordAnswerError, type SharedRecordKeptV1, type SharedRecordSourceV1 } from './shared-record-check-v1';
import { isCanonicalRevealTermsV1, readSharedRecordListV1, revealsFieldsV1, type SharedRecordListRowV1, type SharedRecordRevealTermsV1 } from './shared-record-list-v1';
import { SHARED_RECORD_SCHEMA_V2, sharedRecordV2KeyProblems, type SharedRecordV2 } from './shared-record-v2';

export const SHARED_RECORD_COPY_SCHEMA_V1 = 'shared-record-copy/v1' as const;
/** The most bytes a copy holds: 64 MiB. A copy over it is not written, and a file over it is not read. */
export const SHARED_RECORD_COPY_MAX_BYTES_V1 = 67108864;
export const SHARED_RECORD_COPY_SALT_LABEL_V1 = 'pacspace:shared-record-copy-salt:v1';

export interface SharedRecordCopyV1 {
  schema: typeof SHARED_RECORD_COPY_SCHEMA_V1;
  /** The link's first page as served, with every page's records and without its list. What PacSpace reported. */
  manifest: Omit<SharedRecordV2, 'list'>;
  /** The list, its salt masked. */
  list: { reveal: SharedRecordRevealTermsV1; maskedSalt: string; rows: SharedRecordListRowV1[] };
  /** One for each row, in the list's order. A history that was not served is null, and that record is never "matches". */
  records: Array<{ number: number; sealHistory: RecordSealHistoryV1 | null; disclosure: RecordDisclosure | null }>;
  /**
   * `none`: the link reveals no field. `not-opened`: it does, and they were not opened when the copy was kept.
   * `opened`: each record's `disclosure` is its revealed fields, in clear.
   */
  fields: 'none' | 'not-opened' | 'opened';
}

export type SharedRecordCopyErrorCode = 'SHARED_RECORD_COPY_MALFORMED' | 'SHARED_RECORD_COPY_TOO_LARGE' | 'SHARED_RECORD_COPY_ADDRESS';

export class SharedRecordCopyError extends Error {
  constructor(readonly code: SharedRecordCopyErrorCode) {
    super(code);
    this.name = 'SharedRecordCopyError';
  }
}

const HEX_64_BARE = /^[0-9a-f]{64}$/;
const COPY_KEYS = ['schema', 'manifest', 'list', 'records', 'fields'] as const;
const LIST_KEYS = ['reveal', 'maskedSalt', 'rows'] as const;
const RECORD_KEYS = ['number', 'sealHistory', 'disclosure'] as const;
const FIELDS = ['none', 'not-opened', 'opened'] as const;

const isPlain = (v: unknown): v is Record<string, unknown> => !!v && typeof v === 'object' && !Array.isArray(v) && Object.getPrototypeOf(v) === Object.prototype;
const hasExactly = (v: Record<string, unknown>, keys: readonly string[]) => Object.keys(v).length === keys.length && keys.every((k) => Object.prototype.hasOwnProperty.call(v, k));

/** The 52 characters of a whole `csl1_` handle, or null. */
function listBodyOf(handle: unknown): string | null {
  const parts = typeof handle === 'string' ? linkHandlePartsV1(handle) : null;
  return parts && parts.prefix === LIST_HANDLE_PREFIX ? parts.body : null;
}

/**
 * A salt masked, or a masked salt unmasked: each byte XOR the SHA-256 of the label, a zero byte and the handle's 52
 * characters. 64 lowercase hex in and out. The same call does both.
 */
export function maskSharedRecordSaltV1(salt: string, handle: string): string {
  const body = listBodyOf(handle);
  if (body === null) throw new SharedRecordCopyError('SHARED_RECORD_COPY_ADDRESS');
  if (typeof salt !== 'string' || !HEX_64_BARE.test(salt)) throw new SharedRecordCopyError('SHARED_RECORD_COPY_MALFORMED');
  const mask = ethers.getBytes(ethers.sha256(ethers.concat([ethers.toUtf8Bytes(SHARED_RECORD_COPY_SALT_LABEL_V1), Uint8Array.of(0), ethers.toUtf8Bytes(body)])));
  const bytes = ethers.getBytes(`0x${salt}`);
  return ethers.hexlify(bytes.map((b, i) => b ^ mask[i])).slice(2);
}

/**
 * The copy of what a check read (`checkSharedRecordV1` with `keep`), under the handle the address gave: its bytes
 * are the UTF-8 of its JCS form. Refuses a handle that is not a whole `csl1_` one, a manifest with no list, and a
 * copy over the size bound.
 */
export function buildSharedRecordCopyV1(input: { kept: SharedRecordKeptV1; handle: string }): { copy: SharedRecordCopyV1; bytes: Uint8Array; byteLength: number } {
  const malformed = () => new SharedRecordCopyError('SHARED_RECORD_COPY_MALFORMED');
  const { kept } = input;
  if (!isPlain(kept) || !isPlain(kept.manifest) || !Array.isArray(kept.records) || !FIELDS.includes(kept.fields)) throw malformed();
  const { list, ...manifest } = kept.manifest;
  if (!isPlain(list) || !isCanonicalRevealTermsV1(list.reveal)) throw malformed();
  let rows: SharedRecordListRowV1[];
  try {
    rows = readSharedRecordListV1(list.rows);
  } catch {
    throw malformed();
  }
  if (kept.records.length !== rows.length || kept.records.some((r, i) => !isPlain(r) || r.number !== rows[i].number)) throw malformed();
  const copy: SharedRecordCopyV1 = {
    schema: SHARED_RECORD_COPY_SCHEMA_V1,
    manifest: { ...manifest, page: { after: 0, next: null } },
    list: { reveal: { mode: list.reveal.mode, fields: [...list.reveal.fields], time: list.reveal.time }, maskedSalt: maskSharedRecordSaltV1(list.salt, input.handle), rows },
    records: kept.records.map((r) => ({ number: r.number, sealHistory: r.sealHistory ?? null, disclosure: kept.fields === 'opened' ? (r.disclosure ?? null) : null })),
    fields: kept.fields,
  };
  if (!readSharedRecordCopyV1(copy).ok) throw malformed();
  const bytes = ethers.toUtf8Bytes(canonicalizeJcs(copy));
  if (bytes.length > SHARED_RECORD_COPY_MAX_BYTES_V1) throw new SharedRecordCopyError('SHARED_RECORD_COPY_TOO_LARGE');
  return { copy, bytes, byteLength: bytes.length };
}

/**
 * A copy's shape: exactly its members; a manifest that is a `shared-record/v2` page without a list, holding one
 * record for each row and nothing after; a list in the one form a list is read in; a record entry for each row in
 * order, each a seal history or null and a disclosure or null; and no disclosure unless the fields were opened.
 */
export function readSharedRecordCopyV1(json: unknown): { ok: true; copy: SharedRecordCopyV1 } | { ok: false; code: 'SHARED_RECORD_COPY_MALFORMED' } {
  const refuse = { ok: false as const, code: 'SHARED_RECORD_COPY_MALFORMED' as const };
  if (!isPlain(json) || !hasExactly(json, COPY_KEYS) || json.schema !== SHARED_RECORD_COPY_SCHEMA_V1) return refuse;
  const { manifest, list, records, fields } = json;
  if (!isPlain(manifest) || manifest.schema !== SHARED_RECORD_SCHEMA_V2 || manifest.list !== undefined) return refuse;
  if (sharedRecordV2KeyProblems(manifest).length > 0 || !Array.isArray(manifest.members)) return refuse;
  if (!isPlain(manifest.page) || manifest.page.after !== 0 || manifest.page.next !== null) return refuse;
  if (!isPlain(list) || !hasExactly(list, LIST_KEYS) || !isCanonicalRevealTermsV1(list.reveal)) return refuse;
  if (typeof list.maskedSalt !== 'string' || !HEX_64_BARE.test(list.maskedSalt)) return refuse;
  let rows: SharedRecordListRowV1[];
  try {
    rows = readSharedRecordListV1(list.rows);
  } catch {
    return refuse;
  }
  if (typeof fields !== 'string' || !(FIELDS as readonly string[]).includes(fields)) return refuse;
  if ((fields === 'none') !== !revealsFieldsV1(list.reveal)) return refuse;
  if (!Array.isArray(records) || records.length !== rows.length) return refuse;
  for (let i = 0; i < rows.length; i += 1) {
    const r = records[i];
    if (!isPlain(r) || !hasExactly(r, RECORD_KEYS) || r.number !== rows[i].number) return refuse;
    if (r.sealHistory !== null && (!isPlain(r.sealHistory) || r.sealHistory.schema !== RECORD_SEAL_HISTORY_SCHEMA_V1)) return refuse;
    if (r.disclosure !== null && (!isPlain(r.disclosure) || fields !== 'opened')) return refuse;
  }
  return { ok: true, copy: json as unknown as SharedRecordCopyV1 };
}

/**
 * A copy as the answers `checkSharedRecordV1` reads, so a copy is checked by the same code as the link was. With
 * the link's address given again, `handle` is its handle: the salt is unmasked under it and the check holds the
 * list to it. With none, `handle` is null and the list is not compared with an address; the salt stays masked.
 */
export function sharedRecordCopySourceV1(copy: SharedRecordCopyV1, handle: string | null): { handle: string | null; source: SharedRecordSourceV1 } {
  if (handle !== null && listBodyOf(handle) === null) throw new SharedRecordCopyError('SHARED_RECORD_COPY_ADDRESS');
  const salt = handle === null ? copy.list.maskedSalt : maskSharedRecordSaltV1(copy.list.maskedSalt, handle);
  const byNumber = new Map(copy.records.map((r) => [r.number, r] as const));
  const source: SharedRecordSourceV1 = {
    async page(after) {
      if (after !== 0) throw new SharedRecordAnswerError('refused');
      return { ...copy.manifest, list: { reveal: copy.list.reveal, salt, rows: copy.list.rows }, page: { after: 0, next: null } };
    },
    async seals(number) {
      const history = byNumber.get(number)?.sealHistory ?? null;
      // A history the link did not serve when the copy was kept: nothing to check, and never "matches".
      if (history === null) throw new SharedRecordAnswerError('unreachable');
      return history;
    },
  };
  if (copy.fields === 'opened') source.disclosure = async (number) => byNumber.get(number)?.disclosure ?? null;
  return { handle, source };
}
