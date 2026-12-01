/**
 * The check of a link with a list (ADR 0021; records infrastructure plan, piece 3; spec
 * `docs/spec/records/shared-record-check-v1.md`). One function, `checkSharedRecordV1`, that the Shared Record page
 * and the checker both run, so the two cannot come to different results from the same answers.
 *
 * It makes no request of its own. What the link serves comes through `source`, and the proof layer through the
 * readers `proofLayer` gives, so the same code runs in a browser, in the checker, on a kept copy and on the vectors
 * in `__vectors__/shared-record-check-v1.json`.
 *
 * What it holds, in order:
 *
 * 1. The collection. The reveal terms, the rows and the salt served must be the list the address names: their
 *    fingerprint is the handle's 52 characters. The records served across every page must be exactly those rows.
 *    This is computation alone: no proof layer read and no key.
 * 2. Each record, as served. Its seal history is the row's record on the row's network and contract; every entry
 *    through the close is there, committed, and passes its own checks; the entry at the close carries the row's seal.
 * 3. Each record, against the proof layer. Every served entry is one write in the contract's own log for that
 *    record, the writes stand in the log in the entries' order with no other write among them, none stands before
 *    the first, and any write after the last only carries the record on. The record's word today is read too.
 * 4. Each revealed field, when the address carries its key: opened, and matched to its entry's seal with the batch
 *    root read from the proof layer.
 *
 * Three results, for a record and for the link: `matches`, `fails`, `not-checked`. A record that could not be read
 * to its first write is `not-checked`, never `matches`, and a link is `matches` only when every record is.
 */
import type { RecordChainReader, RecordWrite } from '../demo/independent-verify-records';
import type { LayoutRegistry } from '../proof/slot-encoding-v1';
import { splitWordV1 } from '../proof/slot-encoding-v1';
import { verifyRecordDisclosureV1, type RecordDisclosure } from '../records-crypto/record-disclosure-v1';
import { RECORDS_LAYOUT_NOT_READ } from './layout-not-read';
import { mirrorRefusalOf } from './ledger-write-search-v1';
import { LINK_HANDLE_PREFIX, LIST_HANDLE_PREFIX, hasListHandlePrefixV1, linkHandlePartsV1, normalizeLinkHandleV1, type LinkHandlePrefix } from './link-handle-v1';
import { openRevealV1 } from './reader-crypto-v1';
import { RECORD_SEAL_HISTORY_SCHEMA_V1, disclosureFormOfV1, readChainRootsV1, verifyRecordSealHistoryV1, type RecordSealHistoryV1 } from './record-seal-history-v1';
import {
  SHARED_RECORD_LIST_MAX_V1,
  isCanonicalRevealTermsV1,
  readSharedRecordListV1,
  revealsFieldsV1,
  sharedRecordHandleNamesListV1,
  type SharedRecordListRowV1,
  type SharedRecordRevealTermsV1,
} from './shared-record-list-v1';
import { SHARED_RECORD_SCHEMA_V2, sharedRecordV2KeyProblems, type SharedRecordMemberV2, type SharedRecordV2 } from './shared-record-v2';

export const SHARED_RECORD_CHECK_SCHEMA_V1 = 'shared-record-check/v1' as const;

export type SharedRecordCheckStatusV1 = 'matches' | 'fails' | 'not-checked';

// ------------------------------------------------------------------ the address

export interface SharedRecordAddressV1 {
  /** The origin the address names, as a URL gives it. */
  origin: string;
  host: string;
  /** The handle, percent-decoded, trimmed and lowercased. A credential: it opens the link. */
  handle: string;
  prefix: LinkHandlePrefix | null;
  /** The part after `#`, as written and without the `#`. It never leaves the machine that read the address. */
  fragment: string;
}

/**
 * A link's address as the page and the checker both read it: `https://<host>/c/<handle>` with or without the
 * closing slash, in any letter case, percent-encoded or not (`http` only on this machine). Whatever the path holds
 * after the handle is not read. A handle that begins as a link with a list does must be a whole one: 52 characters
 * whose last is `a` or `q`, then 4. Null for anything else.
 */
export function readSharedRecordAddressV1(text: unknown): SharedRecordAddressV1 | null {
  if (typeof text !== 'string') return null;
  let url: URL;
  try {
    url = new URL(text.trim());
  } catch {
    return null;
  }
  const local = url.hostname === 'localhost' || url.hostname === '127.0.0.1';
  if (!(url.protocol === 'https:' || (url.protocol === 'http:' && local)) || url.username || url.password) return null;
  const match = /^\/c\/([^/]+)(?:\/.*)?$/i.exec(url.pathname);
  if (!match) return null;
  const handle = normalizeLinkHandleV1(match[1]);
  if (!handle) return null;
  let prefix: LinkHandlePrefix | null = null;
  if (hasListHandlePrefixV1(handle)) {
    if (!linkHandlePartsV1(handle)) return null;
    prefix = LIST_HANDLE_PREFIX;
  } else if (handle.startsWith(LINK_HANDLE_PREFIX)) {
    prefix = LINK_HANDLE_PREFIX;
  }
  return { origin: url.origin, host: url.host, handle, prefix, fragment: url.hash.replace(/^#/, '') };
}

/** What a handle answers as before any code: a trail link, a single-record link, or a Balance link. */
export type SharedRecordAnswersAsV1 = 'trail' | 'record' | 'balance';

/**
 * What an address opens as, from its handle's prefix and what its host answered. The prefix is in the address the
 * reader was given, so an address that begins as a link with a list does opens only as one: a host that answers it
 * as any other kind of link fails here, before a code is asked for.
 */
export function sharedRecordAddressOpensV1(handle: string, answersAs: SharedRecordAnswersAsV1): 'list' | 'trail' | 'record' | 'balance' | 'fails' {
  if (hasListHandlePrefixV1(handle)) return answersAs === 'trail' ? 'list' : 'fails';
  return answersAs;
}

// ------------------------------------------------------------------ what the link serves

/**
 * Why `source` could not give an answer. `refused`: the host answered and said no. `unreachable`: it did not answer,
 * answered late, answered with a server error, or kept answering that it is limited.
 */
export class SharedRecordAnswerError extends Error {
  constructor(
    readonly reason: 'refused' | 'unreachable',
    message?: string,
  ) {
    super(message ?? reason);
    this.name = 'SharedRecordAnswerError';
  }
}

/** Read by name, so it holds across two bundled copies of this module. Any other error is `unreachable`. */
function answerErrorOf(error: unknown): 'refused' | 'unreachable' {
  const { name, reason } = (error ?? {}) as { name?: unknown; reason?: unknown };
  return name === 'SharedRecordAnswerError' && reason === 'refused' ? 'refused' : 'unreachable';
}

/** The link's answers, each as parsed JSON and nothing more. Every method may throw a `SharedRecordAnswerError`. */
export interface SharedRecordSourceV1 {
  /** `GET record.json?v=2&after=<after>`. */
  page(after: number): Promise<unknown>;
  /** `GET members/<number>/seals`. */
  seals(number: number): Promise<unknown>;
  /** `GET reveals?after=<after>`: the sealed reveals, opened here with the link key. */
  reveals?(after: number): Promise<unknown>;
  /** A kept copy's own reading of a record's fields, already opened: the disclosure, or null. Takes the place of `reveals`. */
  disclosure?(number: number): Promise<unknown>;
}

// ------------------------------------------------------------------ the result

export type SharedRecordLinkCodeV1 =
  // fails
  | 'LINK_NOT_A_LIST'
  | 'MANIFEST_INVALID'
  | 'LIST_ON_LATER_PAGE'
  | 'LIST_INVALID'
  | 'TERMS_DIFFER'
  | 'LIST_NOT_ADDRESS'
  | 'RECORDS_NOT_LIST'
  | 'PAGING_NOT_FORWARD'
  | 'REVEALS_INVALID'
  | 'REVEAL_OFF_LIST'
  // not checked
  | 'LINK_HAS_NO_LIST'
  | 'MANIFEST_NOT_READ';

export type SharedRecordRecordCodeV1 =
  // fails: as served
  | 'HISTORY_NOT_SERVED'
  | 'HISTORY_INVALID'
  | 'HISTORY_OTHER_RECORD'
  | 'ENTRY_MISSING'
  | 'ENTRY_NOT_COMMITTED'
  | 'ENTRY_FAILED'
  | 'CLOSE_SEAL_DIFFERS'
  // fails: against the proof layer
  | 'ENTRY_NOT_WRITTEN'
  | 'WRITE_NOT_SERVED'
  | 'WRITE_BEFORE_FIRST'
  | 'RECORD_SET_BACK'
  | 'CURRENT_WORD_ZERO'
  | 'CURRENT_WORD_EARLIER'
  // fails: revealed fields
  | 'REVEAL_MISSING'
  | 'REVEAL_NOT_OPENED'
  | 'FIELDS_DO_NOT_MATCH'
  // not checked
  | 'HISTORY_NOT_READ'
  | 'LAYOUT_NOT_READ'
  | 'SOURCE_UNKNOWN'
  | 'SOURCE_NOT_READ'
  | 'BUDGET_SPENT'
  | 'LOG_PAST_BOUNDS'
  | 'REVEALS_NOT_READ'
  | 'ROOT_NOT_READ';

/** Keyed by the type, so a code added to it and not here does not compile. */
const RECORD_CODE_STATUS: Record<SharedRecordRecordCodeV1, 'fails' | 'not-checked'> = {
  HISTORY_NOT_SERVED: 'fails',
  HISTORY_INVALID: 'fails',
  HISTORY_OTHER_RECORD: 'fails',
  ENTRY_MISSING: 'fails',
  ENTRY_NOT_COMMITTED: 'fails',
  ENTRY_FAILED: 'fails',
  CLOSE_SEAL_DIFFERS: 'fails',
  ENTRY_NOT_WRITTEN: 'fails',
  WRITE_NOT_SERVED: 'fails',
  WRITE_BEFORE_FIRST: 'fails',
  RECORD_SET_BACK: 'fails',
  CURRENT_WORD_ZERO: 'fails',
  CURRENT_WORD_EARLIER: 'fails',
  REVEAL_MISSING: 'fails',
  REVEAL_NOT_OPENED: 'fails',
  FIELDS_DO_NOT_MATCH: 'fails',
  HISTORY_NOT_READ: 'not-checked',
  LAYOUT_NOT_READ: 'not-checked',
  SOURCE_UNKNOWN: 'not-checked',
  SOURCE_NOT_READ: 'not-checked',
  BUDGET_SPENT: 'not-checked',
  LOG_PAST_BOUNDS: 'not-checked',
  REVEALS_NOT_READ: 'not-checked',
  ROOT_NOT_READ: 'not-checked',
};

const LINK_CODE_STATUS: Record<SharedRecordLinkCodeV1, 'fails' | 'not-checked'> = {
  LINK_NOT_A_LIST: 'fails',
  MANIFEST_INVALID: 'fails',
  LIST_ON_LATER_PAGE: 'fails',
  LIST_INVALID: 'fails',
  TERMS_DIFFER: 'fails',
  LIST_NOT_ADDRESS: 'fails',
  RECORDS_NOT_LIST: 'fails',
  PAGING_NOT_FORWARD: 'fails',
  REVEALS_INVALID: 'fails',
  REVEAL_OFF_LIST: 'fails',
  LINK_HAS_NO_LIST: 'not-checked',
  MANIFEST_NOT_READ: 'not-checked',
};

/** Every code with the result it gives, for the reports that word them and the tests that hold each to a vector. */
export const SHARED_RECORD_CHECK_CODES_V1 = { link: LINK_CODE_STATUS, record: RECORD_CODE_STATUS } as const;

export interface SharedRecordEntryCheckV1 {
  /** From 1, as a report speaks it. */
  entry: number;
  /** After the record's close on this link: served, checked the same way, and no part of the collection. */
  afterClose: boolean;
  /** The time the proof layer gives the entry's write, ISO 8601 to the millisecond; null when its write was not read. */
  committedAt: string | null;
  transactionHash: string | null;
}

export interface SharedRecordShownEntryV1 {
  entry: number;
  fields: Array<{ pointer: string; value: unknown }>;
  withheld: number;
}

export interface SharedRecordFieldsCheckV1 {
  /** `none`: the link reveals no field. `not-opened`: it does, and no key was given. */
  status: 'none' | 'not-opened' | 'matches' | 'fails' | 'not-checked';
  entries: SharedRecordShownEntryV1[];
}

export interface SharedRecordRecordCheckV1 {
  number: number;
  recordKey: string;
  chainId: number;
  contractAddress: string;
  status: SharedRecordCheckStatusV1;
  code: SharedRecordRecordCodeV1 | null;
  /** The entry a result names, from 1, where it names one. */
  failedEntry: number | null;
  /** The record's close on this link, from 1: the list's `lastSeq` and one. */
  closeEntry: number;
  entries: SharedRecordEntryCheckV1[];
  /** Entries after the close that are still committing. Reported, never a failure. */
  committingAfterClose: number;
  /** Writes read after the last served entry, each carrying the record on: it has moved on since it was read. */
  laterWrites: number;
  /**
   * The record's word today is not the one the last served entry left. On its own it is reported, never a failure;
   * it is also true beside a failure that moved the word, and false whenever the word was not read.
   */
  changedSince: boolean;
  fields: SharedRecordFieldsCheckV1;
  /** The source the proof layer was read from for this record, as its reader names it; null when none was read. */
  source: string | null;
  /**
   * Requests made of the proof layer for this record alone: its search of the log, answered or not, and its word.
   * A batch root is counted once in the run's total, and a whole-log read under `full` is its reader's own, held
   * to that reader's bounds: neither is counted here.
   */
  requests: number;
}

/** What PacSpace reports about the link. Shown apart from the check: nothing here is held to the address. */
export interface SharedRecordCoverV1 {
  reference: string;
  organization: string;
  sharedOn: string;
  endsOn: string;
}

/** What a check read, for a kept copy: the first page with every page's records, and each record's history and fields. */
export interface SharedRecordKeptV1 {
  manifest: SharedRecordV2;
  /**
   * One for each row, in the list's order. A history is kept as it was served, whether or not it passed, so a copy
   * checked again comes to the same result; null when none was served, or what was served was not a seal history.
   */
  records: Array<{ number: number; sealHistory: RecordSealHistoryV1 | null; disclosure: RecordDisclosure | null }>;
  /** Whether the fields were opened when this was read. Reveals that could not be read count as not opened. */
  fields: 'none' | 'not-opened' | 'opened';
}

export interface SharedRecordCheckV1 {
  schema: typeof SHARED_RECORD_CHECK_SCHEMA_V1;
  status: SharedRecordCheckStatusV1;
  code: SharedRecordLinkCodeV1 | null;
  mode: 'default' | 'full';
  /** The list against the address. `not-compared`: no address was given, which only a kept copy allows. */
  collection: { status: 'matches' | 'fails' | 'not-compared' | 'not-checked'; records: number };
  cover: SharedRecordCoverV1 | null;
  reveal: SharedRecordRevealTermsV1 | null;
  /**
   * `none`: the terms reveal no field. `not-opened`: they do, and no key was given. `not-read`: a key was given and
   * the link's reveals could not be read. `opened`: the reveals were read and each record's is in its result.
   */
  fields: 'none' | 'not-opened' | 'not-read' | 'opened';
  counts: { records: number; matches: number; fails: number; notChecked: number };
  records: SharedRecordRecordCheckV1[];
  /** Each network and contract read, with the source it was read from. */
  sources: Array<{ chainId: number; contractAddress: string; source: string | null; records: number }>;
  /** Requests made of the proof layer in all: every record's own, and each batch root read. Not a whole-log read under `full`. */
  requests: number;
  kept?: SharedRecordKeptV1;
}

// ------------------------------------------------------------------ what a run is given

/** The most requests of the proof layer for one record in the default check: its word, then one for each six days of its life. */
export const SHARED_RECORD_CHECK_RECORD_REQUESTS_V1 = 40;
/**
 * The most requests of the proof layer for one run: 200 records at a record's whole budget, and room for the batch
 * roots their fields need.
 */
export const SHARED_RECORD_CHECK_RUN_REQUESTS_V1 = 10_000;
/** The longest one record's read of the log may take, milliseconds. */
export const SHARED_RECORD_CHECK_RECORD_MS_V1 = 60_000;
/** A 429 from the source is waited out at most this many times for one record. */
export const SHARED_RECORD_CHECK_WAITS_V1 = 3;
/** A source that has not answered this many records in a row is not asked again in the run. */
export const SHARED_RECORD_CHECK_UNANSWERED_V1 = 3;

export interface SharedRecordCheckBudgetV1 {
  recordRequests: number;
  runRequests: number;
  recordMs: number;
}

export interface SharedRecordProofLayerV1 {
  reader: RecordChainReader;
  /** How a report names where this reader reads: a mirror's origin, or "an RPC endpoint". Never a secret. */
  source: string;
}

export interface SharedRecordCheckInputV1 {
  /**
   * The handle from the address the reader was given, normalized. Never taken from an answer. Null only for a kept
   * copy checked with no address: the list is then not compared with one.
   */
  handle: string | null;
  source: SharedRecordSourceV1;
  /** The key after `#`: its bytes, or the reveal key a browser keeps. Null when the address has no `#` part. */
  linkKey?: Uint8Array | CryptoKey | null;
  layouts: LayoutRegistry;
  /** The proof layer reader for a row's network and contract, or null when no source is known for that network. */
  proofLayer: (chain: { chainId: number; contractAddress: string }) => SharedRecordProofLayerV1 | null;
  /** The checker's `--full`: each reader's whole log (`getRecordWrites`) in place of the search of a span. */
  full?: boolean;
  budget?: Partial<SharedRecordCheckBudgetV1>;
  /** Records checked at once. One by default. */
  inFlight?: number;
  now?: () => number;
  /** Called as each record's result is known, in any order. */
  onRecord?: (record: SharedRecordRecordCheckV1, progress: { done: number; of: number }) => void;
  /** Awaited between records, so a page can paint. */
  pause?: () => Promise<void>;
  /** Return what was read, for a kept copy. */
  keep?: boolean;
  /** Test seam for the 429 waits. */
  sleep?: (ms: number) => Promise<void>;
}

// ------------------------------------------------------------------ small things

const HEX32 = /^0x[0-9a-f]{64}$/;
const ISO_INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}\.\d{3}Z$/;
const DAY = /^\d{4}-\d{2}-\d{2}$/;
const INSTANT = /^\d{4}-\d{2}-\d{2}T\d{2}:\d{2}:\d{2}(\.\d{1,9})?Z$/;
const CONSENSUS = /^\d{1,12}\.\d{9}$/;
const ZERO_WORD = `0x${'0'.repeat(64)}`;

const isPlain = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);
/** Two servings of the reveal terms say the same thing. The list's own are already held to the canonical form. */
const sameTerms = (a: unknown, b: SharedRecordRevealTermsV1) =>
  isCanonicalRevealTermsV1(a) && a.mode === b.mode && a.time === b.time && a.fields.length === b.fields.length && a.fields.every((f, i) => f === b.fields[i]);

class LinkStop extends Error {
  constructor(readonly code: SharedRecordLinkCodeV1) {
    super(code);
  }
}

class RecordStop extends Error {
  constructor(
    readonly code: SharedRecordRecordCodeV1,
    readonly entry: number | null = null,
  ) {
    super(code);
  }
}

// ------------------------------------------------------------------ 1. the collection

interface ReadManifest {
  first: SharedRecordV2;
  members: SharedRecordMemberV2[];
  rows: SharedRecordListRowV1[] | null;
}

/** The whole `shared-record/v2` shape of a page, or null: the schema name, the exact keys, and a well formed page marker. */
function readPage(raw: unknown): SharedRecordV2 | null {
  if (!isPlain(raw) || raw.schema !== SHARED_RECORD_SCHEMA_V2) return null;
  if (sharedRecordV2KeyProblems(raw).length > 0) return null;
  if (!Array.isArray(raw.members) || !isPlain(raw.page) || !isPlain(raw.link) || !isPlain(raw.reveal)) return null;
  const { after, next } = raw.page as { after?: unknown; next?: unknown };
  if (!Number.isSafeInteger(after) || (next !== null && !Number.isSafeInteger(next))) return null;
  for (const member of raw.members) {
    if (!isPlain(member) || !Number.isSafeInteger(member.number)) return null;
  }
  return raw as unknown as SharedRecordV2;
}

/**
 * Every page of the link, the first to the last. The list is read from the first page only; a page after it that
 * carries one fails. Each page's records must follow the last, and a page that is not the last must carry a record
 * and point past its own, so the read ends within the list's own length whatever the host answers.
 */
async function readManifest(source: SharedRecordSourceV1): Promise<ReadManifest> {
  let first: SharedRecordV2 | null = null;
  const members: SharedRecordMemberV2[] = [];
  let after = 0;
  for (;;) {
    let raw: unknown;
    try {
      raw = await source.page(after);
    } catch {
      throw new LinkStop('MANIFEST_NOT_READ');
    }
    const page = readPage(raw);
    if (!page) throw new LinkStop('MANIFEST_INVALID');
    if (page.page.after !== after) throw new LinkStop('PAGING_NOT_FORWARD');
    if (first === null) first = page;
    else if (page.list !== undefined) throw new LinkStop('LIST_ON_LATER_PAGE');
    let last = after;
    for (const member of page.members) {
      if (member.number <= last) throw new LinkStop('PAGING_NOT_FORWARD');
      last = member.number;
      members.push(member);
      if (members.length > SHARED_RECORD_LIST_MAX_V1) throw new LinkStop('RECORDS_NOT_LIST');
    }
    const next = page.page.next;
    if (next === null) break;
    if (page.members.length === 0 || next < last || next <= after) throw new LinkStop('PAGING_NOT_FORWARD');
    after = next;
  }
  let rows: SharedRecordListRowV1[] | null = null;
  if (first.list !== undefined) {
    try {
      rows = readSharedRecordListV1(first.list.rows);
    } catch {
      throw new LinkStop('LIST_INVALID');
    }
    if (!isCanonicalRevealTermsV1(first.list.reveal)) throw new LinkStop('LIST_INVALID');
  }
  return { first, members, rows };
}

const ROW_FIELDS = ['number', 'recordKey', 'chainId', 'contractAddress', 'lastSeq', 'lastSeal'] as const;

/** The records served are exactly the list's rows: the same count, in the same order, each agreeing on all six fields. */
function recordsAreList(members: SharedRecordMemberV2[], rows: SharedRecordListRowV1[]): boolean {
  if (members.length !== rows.length) return false;
  return rows.every((row, i) => ROW_FIELDS.every((field) => (members[i] as unknown as Record<string, unknown>)[field] === row[field]));
}

// ------------------------------------------------------------------ 2. a record, as served

interface ServedEntry {
  seq: number;
  previousWord: string;
  newWord: string;
  batchId: number;
}

interface ServedRecord {
  history: RecordSealHistoryV1;
  /** Every committed entry served, from the first, in order. */
  entries: ServedEntry[];
  committingAfterClose: number;
  /** The latest time served for an entry, or null when any entry has none: the read then runs to now. */
  latest: string | null;
}

/** A served time as an instant: a day counts as that day's end. Null for anything else. */
function servedInstant(time: unknown): number | null {
  if (typeof time !== 'string') return null;
  const text = DAY.test(time) ? `${time}T23:59:59.999Z` : INSTANT.test(time) ? time : null;
  if (text === null) return null;
  const at = Date.parse(text);
  return Number.isFinite(at) ? at : null;
}

function readServedRecord(raw: unknown, row: SharedRecordListRowV1, layouts: LayoutRegistry): ServedRecord {
  if (!isPlain(raw) || raw.schema !== RECORD_SEAL_HISTORY_SCHEMA_V1) throw new RecordStop('HISTORY_INVALID');
  const verified = verifyRecordSealHistoryV1(raw, { layouts });
  if (verified.code === RECORDS_LAYOUT_NOT_READ) throw new RecordStop('LAYOUT_NOT_READ');
  if (!verified.schemaOk || !verified.digestOk || !verified.layoutOk) throw new RecordStop('HISTORY_INVALID');
  const history = raw as unknown as RecordSealHistoryV1;
  if (history.recordKey !== row.recordKey || history.chain.chainId !== row.chainId || history.chain.contractAddress !== row.contractAddress) {
    throw new RecordStop('HISTORY_OTHER_RECORD');
  }
  // A history that lists its entries out of order comes back with no entry results.
  if (verified.perEntry.length !== history.entries.length) throw new RecordStop('HISTORY_INVALID');
  const bySeq = new Map(history.entries.map((e) => [e.seq, e] as const));
  const pending = new Map<number, 'queued' | 'failed'>();
  for (const p of history.pending) if (p.seq !== null) pending.set(p.seq, p.status);
  const failed = new Set(verified.perEntry.filter((e) => e.failedCheck !== null).map((e) => e.seq));
  for (let seq = 0; seq <= row.lastSeq; seq += 1) {
    if (!bySeq.has(seq)) throw new RecordStop(pending.has(seq) ? 'ENTRY_NOT_COMMITTED' : 'ENTRY_MISSING', seq + 1);
    if (failed.has(seq)) throw new RecordStop('ENTRY_FAILED', seq + 1);
  }
  const close = bySeq.get(row.lastSeq)!;
  if (splitWordV1(close.newWord).sealTag !== row.lastSeal) throw new RecordStop('CLOSE_SEAL_DIFFERS', row.lastSeq + 1);
  // After the close: entries served there are held to the same checks, in an unbroken run from the close.
  const entries: ServedEntry[] = [];
  let seq = 0;
  for (; bySeq.has(seq); seq += 1) {
    if (failed.has(seq)) throw new RecordStop('ENTRY_FAILED', seq + 1);
    const e = bySeq.get(seq)!;
    entries.push({ seq, previousWord: e.previousWord, newWord: e.newWord, batchId: e.batchId });
  }
  // An entry served past a gap has no entry before it to stand on.
  if (history.entries.some((e) => e.seq > seq)) throw new RecordStop('ENTRY_MISSING', seq + 1);
  let committingAfterClose = 0;
  for (const [at, status] of pending) if (at > row.lastSeq && status === 'queued') committingAfterClose += 1;
  const times = new Map((history.ledger?.batches ?? []).map((b) => [b.batchId, servedInstant(b.blockTime)] as const));
  let latest: number | null = Number.NEGATIVE_INFINITY;
  for (const e of entries) {
    const at = times.get(e.batchId) ?? null;
    if (at === null) {
      latest = null;
      break;
    }
    latest = Math.max(latest, at);
  }
  return { history, entries, committingAfterClose, latest: latest === null ? null : new Date(latest).toISOString() };
}

// ------------------------------------------------------------------ 3. a record, against the proof layer

interface LogWrite {
  previousWord: string;
  newWord: string;
  committedAt: string | null;
  transactionHash: string | null;
  /** Where the write sits in its source's order. */
  at: bigint;
  index: number;
}

/**
 * The writes a reader gave, each held to its patterns and put in the log's own order: a mirror's consensus timestamp
 * and then the log's index, or the block and then the index. A log given twice is one log. Null when a write is not
 * well formed, names another contract, has no place in the order, or two logs claim one place with different words:
 * the source was then not read.
 */
function readLogWrites(raw: unknown, contractAddress: string): LogWrite[] | null {
  if (!Array.isArray(raw)) return null;
  const byPlace = new Map<string, LogWrite>();
  const mirror = raw.length > 0 && raw.every((w) => isPlain(w) && typeof w.consensusTimestamp === 'string');
  for (const w of raw as RecordWrite[]) {
    if (!isPlain(w)) return null;
    const previousWord = typeof w.previousWord === 'string' ? w.previousWord.toLowerCase() : '';
    const newWord = typeof w.newWord === 'string' ? w.newWord.toLowerCase() : '';
    if (!HEX32.test(previousWord) || !HEX32.test(newWord)) return null;
    if (w.contractAddress !== undefined && String(w.contractAddress).toLowerCase() !== contractAddress) return null;
    const index = w.logIndex;
    if (typeof index !== 'number' || !Number.isSafeInteger(index) || index < 0) return null;
    let at: bigint;
    if (mirror) {
      const stamp = w.consensusTimestamp as string;
      if (!CONSENSUS.test(stamp)) return null;
      const [seconds, nanos] = stamp.split('.');
      at = BigInt(seconds) * 1_000_000_000n + BigInt(nanos);
    } else {
      if (typeof w.blockNumber !== 'number' || !Number.isSafeInteger(w.blockNumber) || w.blockNumber < 0) return null;
      at = BigInt(w.blockNumber);
    }
    const place = `${at}:${index}`;
    const seen = byPlace.get(place);
    if (seen) {
      if (seen.previousWord !== previousWord || seen.newWord !== newWord) return null;
      continue;
    }
    const hash = typeof w.transactionHash === 'string' ? w.transactionHash.toLowerCase() : '';
    byPlace.set(place, {
      previousWord,
      newWord,
      committedAt: typeof w.committedAt === 'string' && ISO_INSTANT.test(w.committedAt) ? w.committedAt : null,
      transactionHash: HEX32.test(hash) ? hash : null,
      at,
      index,
    });
  }
  return [...byPlace.values()].sort((a, b) => (a.at < b.at ? -1 : a.at > b.at ? 1 : a.index - b.index));
}

interface HeldToLog {
  /** The write of each served entry that was read, by seq. */
  writes: Map<number, LogWrite>;
  laterWrites: number;
}

/**
 * The served entries held to the record's writes, `log` being every write of the record from some point to the end
 * of what was read, in order. `whole` says the log starts at the record's first write (the default check read back
 * to a write on zero) or is the contract's whole log (`--full`).
 *
 * The first write in `log` that is a served entry anchors the rest. Nothing may stand before it. From it, the log
 * must be the served entries in order, one write each, until the last served entry. After that every write must
 * carry the record on: it stands on the word before it, and its word is not zero and not one the record held.
 */
function holdToLog(entries: ServedEntry[], log: LogWrite[], whole: boolean): HeldToLog {
  const isEntry = (w: LogWrite, e: ServedEntry) => w.previousWord === e.previousWord && w.newWord === e.newWord;
  const anchor = log.findIndex((w) => entries.some((e) => isEntry(w, e)));
  if (anchor === -1) {
    // No served entry was read. With the log read back to the record's first write, none of them was ever written.
    // Short of that nothing is known: writes read here may be later ones that carry the record on.
    if (whole) throw new RecordStop('ENTRY_NOT_WRITTEN', 1);
    throw new RecordStop('BUDGET_SPENT');
  }
  const start = entries.findIndex((e) => isEntry(log[anchor], e));
  if (anchor > 0) throw new RecordStop(start === 0 ? 'WRITE_BEFORE_FIRST' : 'WRITE_NOT_SERVED', start === 0 ? null : start);
  const writes = new Map<number, LogWrite>();
  let at = 0;
  for (let i = start; i < entries.length; i += 1, at += 1) {
    if (at >= log.length) throw new RecordStop('ENTRY_NOT_WRITTEN', entries[i].seq + 1);
    if (!isEntry(log[at], entries[i])) throw new RecordStop('WRITE_NOT_SERVED', entries[i].seq + 1);
    writes.set(entries[i].seq, log[at]);
  }
  const held = new Set<string>([ZERO_WORD, ...entries.map((e) => e.newWord)]);
  let before = entries[entries.length - 1].newWord;
  let laterWrites = 0;
  for (; at < log.length; at += 1) {
    const w = log[at];
    if (w.previousWord !== before || held.has(w.newWord)) throw new RecordStop('RECORD_SET_BACK');
    held.add(w.newWord);
    before = w.newWord;
    laterWrites += 1;
  }
  if (start > 0) {
    // The entries before the anchor were not read. With the whole log in hand they were never written.
    throw new RecordStop(whole ? 'ENTRY_NOT_WRITTEN' : 'BUDGET_SPENT', whole ? 1 : null);
  }
  return { writes, laterWrites };
}

// ------------------------------------------------------------------ the run

interface Run {
  input: SharedRecordCheckInputV1;
  budget: SharedRecordCheckBudgetV1;
  /** Requests of the proof layer the run may still make. */
  left: number;
  spent: number;
  readers: Map<string, SharedRecordProofLayerV1 | null>;
  roots: Map<string, Promise<string | null>>;
  sources: Map<string, SourceState>;
}

/** What a run has learned of one source, so the records after do not learn it again. */
interface SourceState {
  /** Records in a row whose read this source did not answer. A read it answers sets it back to zero. */
  unanswered: number;
  /** Under `full`: why the whole log could not be read, once that is known. */
  wholeLog: SharedRecordRecordCodeV1 | null;
}

function sourceStateOf(run: Run, row: { chainId: number; contractAddress: string }): SourceState {
  const key = `${row.chainId}:${row.contractAddress}`;
  let state = run.sources.get(key);
  if (!state) {
    state = { unanswered: 0, wholeLog: null };
    run.sources.set(key, state);
  }
  return state;
}

function readerFor(run: Run, row: { chainId: number; contractAddress: string }): SharedRecordProofLayerV1 | null {
  const key = `${row.chainId}:${row.contractAddress}`;
  if (!run.readers.has(key)) {
    let made: SharedRecordProofLayerV1 | null = null;
    try {
      made = run.input.proofLayer({ chainId: row.chainId, contractAddress: row.contractAddress });
    } catch {
      made = null;
    }
    run.readers.set(key, made);
  }
  return run.readers.get(key) ?? null;
}

function emptyRecord(row: SharedRecordListRowV1): SharedRecordRecordCheckV1 {
  return {
    number: row.number,
    recordKey: row.recordKey,
    chainId: row.chainId,
    contractAddress: row.contractAddress,
    status: 'not-checked',
    code: null,
    failedEntry: null,
    closeEntry: row.lastSeq + 1,
    entries: [],
    committingAfterClose: 0,
    laterWrites: 0,
    changedSince: false,
    fields: { status: 'none', entries: [] },
    source: null,
    requests: 0,
  };
}

/** One batch root from the proof layer, read once a run for each contract and batch; null when it was not read. */
function rootFor(run: Run, row: SharedRecordListRowV1, layer: SharedRecordProofLayerV1, batchId: number): Promise<string | null> {
  const key = `${row.chainId}:${row.contractAddress}:${batchId}`;
  let root = run.roots.get(key);
  if (!root) {
    if (run.left < 1) return Promise.resolve(null);
    run.left -= 1;
    run.spent += 1;
    root = readChainRootsV1(layer.reader, [batchId]).then((read) => read.chainRoots[String(batchId)] ?? null);
    run.roots.set(key, root);
  }
  return root;
}

type FieldsGiven =
  | { kind: 'none' }
  | { kind: 'not-opened' }
  | { kind: 'not-read' }
  /** `disclosure` is what opened; null where nothing was served for the record, or it did not open. */
  | { kind: 'opened'; disclosure: unknown | null; served: boolean };

async function checkFields(run: Run, row: SharedRecordListRowV1, served: ServedRecord, given: FieldsGiven, layer: SharedRecordProofLayerV1 | null): Promise<{ fields: SharedRecordFieldsCheckV1; stop: RecordStop | null; disclosure: RecordDisclosure | null }> {
  const none = (status: SharedRecordFieldsCheckV1['status'], stop: RecordStop | null = null) => ({ fields: { status, entries: [] }, stop, disclosure: null });
  if (given.kind === 'none') return none('none');
  if (given.kind === 'not-opened') return none('not-opened');
  if (given.kind === 'not-read') return none('not-checked', new RecordStop('REVEALS_NOT_READ'));
  if (given.disclosure === null) return none('fails', new RecordStop(given.served ? 'REVEAL_NOT_OPENED' : 'REVEAL_MISSING'));
  const disclosure = given.disclosure as RecordDisclosure;
  const fails = { fields: { status: 'fails' as const, entries: [] }, stop: new RecordStop('FIELDS_DO_NOT_MATCH'), disclosure };
  if (!isPlain(disclosure) || typeof disclosure.recordKey !== 'string' || disclosure.recordKey.toLowerCase() !== row.recordKey) return fails;
  let form: ReturnType<typeof disclosureFormOfV1>;
  try {
    form = disclosureFormOfV1(served.history, disclosure);
  } catch {
    form = null;
  }
  if (!form) return fails;
  if (!layer) return { fields: { status: 'not-checked', entries: [] }, stop: new RecordStop('SOURCE_UNKNOWN'), disclosure };
  const chainRoots: Record<string, string> = {};
  for (const batchId of new Set(form.entries.map((e) => e.batchId))) {
    const root = await rootFor(run, row, layer, batchId);
    if (root === null) return { fields: { status: 'not-checked', entries: [] }, stop: new RecordStop('ROOT_NOT_READ'), disclosure };
    chainRoots[String(batchId)] = root;
  }
  let result: Awaited<ReturnType<typeof verifyRecordDisclosureV1>>;
  try {
    result = await verifyRecordDisclosureV1({ form, chainRoots, disclosure });
  } catch {
    return fails;
  }
  if (!result.ok) return { ...fails, stop: new RecordStop('FIELDS_DO_NOT_MATCH', result.seq === null ? null : result.seq + 1) };
  const entries = result.entries.map((e) => ({ entry: e.seq + 1, fields: e.fields.map((f) => ({ pointer: f.pointer, value: f.value })), withheld: e.withheld }));
  return { fields: { status: 'matches', entries }, stop: null, disclosure };
}

async function checkRecord(run: Run, row: SharedRecordListRowV1, given: FieldsGiven, kept: SharedRecordKeptV1['records'] | null): Promise<SharedRecordRecordCheckV1> {
  const { input } = run;
  const out = emptyRecord(row);
  const keep = kept ? { number: row.number, sealHistory: null as RecordSealHistoryV1 | null, disclosure: null as RecordDisclosure | null } : null;
  if (keep) kept!.push(keep);
  let grant = 0;
  let used = 0;
  let read = false;
  let fieldsStop: RecordStop | null = null;
  const stopWith = (stop: RecordStop) => {
    // The first failure stands; a result of not checked gives way to a failure found after it.
    const status = RECORD_CODE_STATUS[stop.code];
    if (out.code !== null && !(out.status === 'not-checked' && status === 'fails')) return;
    out.status = status;
    out.code = stop.code;
    out.failedEntry = stop.entry;
  };
  try {
    let raw: unknown;
    try {
      raw = await input.source.seals(row.number);
    } catch (error) {
      throw new RecordStop(answerErrorOf(error) === 'refused' ? 'HISTORY_NOT_SERVED' : 'HISTORY_NOT_READ');
    }
    // Kept as it was served, before it is held to anything: a history that fails here fails the same way when the
    // copy is checked again. An answer that is not a seal history at all is not kept.
    if (keep && isPlain(raw) && raw.schema === RECORD_SEAL_HISTORY_SCHEMA_V1) keep.sealHistory = raw as unknown as RecordSealHistoryV1;
    const served = readServedRecord(raw, row, input.layouts);
    out.committingAfterClose = served.committingAfterClose;
    out.entries = served.entries.map((e) => ({ entry: e.seq + 1, afterClose: e.seq > row.lastSeq, committedAt: null, transactionHash: null }));

    const layer = readerFor(run, row);
    out.source = layer?.source ?? null;

    // The fields are checked whatever the log says, so a report can show what opened beside a failure.
    const fields = await checkFields(run, row, served, given, layer);
    out.fields = fields.fields;
    fieldsStop = fields.stop;
    if (keep) keep.disclosure = fields.disclosure;

    if (!layer) throw new RecordStop('SOURCE_UNKNOWN');

    // A source that has not answered several records in a row is not asked again this run: every record left on
    // it would wait out the same silence, and come to the same result.
    const state = sourceStateOf(run, row);
    if (state.unanswered >= SHARED_RECORD_CHECK_UNANSWERED_V1) throw new RecordStop('SOURCE_NOT_READ');

    // What this record's own read may ask of the proof layer: its budget, or what is left of the run's. The batch
    // roots its fields needed came out of the run's before this, each read once a run.
    grant = Math.max(0, Math.min(run.budget.recordRequests, run.left));
    run.left -= grant;
    // One request is the record's word, in either mode.
    if (grant < 1) throw new RecordStop('BUDGET_SPENT');

    let log: LogWrite[] | null = null;
    let whole = false;
    // A search the source was too slow for is the source's doing, not the record's length.
    let cutOff = false;
    let logStop: SharedRecordRecordCodeV1 | null = null;
    if (input.full) {
      whole = true;
      // The whole log is read once a run for each source. A read that failed is not made again for the next record.
      if (state.wholeLog !== null) {
        logStop = state.wholeLog;
      } else {
        try {
          log = readLogWrites(await layer.reader.getRecordWrites(row.recordKey), row.contractAddress);
          if (log === null) logStop = 'SOURCE_NOT_READ';
        } catch (error) {
          const refusal = mirrorRefusalOf(error);
          logStop = refusal === 'too-slow' || refusal === 'too-long' ? 'LOG_PAST_BOUNDS' : 'SOURCE_NOT_READ';
          state.wholeLog = logStop;
        }
      }
    } else if (!layer.reader.findRecordWrites) {
      logStop = 'SOURCE_NOT_READ';
    } else if (grant < 2) {
      logStop = 'BUDGET_SPENT';
    } else {
      let asked = 0;
      try {
        const search = await layer.reader.findRecordWrites(row.recordKey, {
          startAt: served.latest,
          done: (writes) => writes.some((w) => typeof w?.previousWord === 'string' && w.previousWord.toLowerCase() === ZERO_WORD),
          budgetMs: run.budget.recordMs,
          maxRequests: grant - 1,
          wholeWindows: true,
          waitOut: { times: SHARED_RECORD_CHECK_WAITS_V1, waitMs: 1000, maxWaitMs: 10_000, ...(input.sleep ? { sleep: input.sleep } : {}) },
          onRequest: () => {
            asked += 1;
          },
          ...(input.now ? { now: input.now } : {}),
        });
        // A reader that does not count as it asks says how many it made.
        if (asked === 0 && Number.isSafeInteger(search.requests) && search.requests > 0) asked = search.requests;
        log = readLogWrites(search.writes, row.contractAddress);
        if (log === null) logStop = 'SOURCE_NOT_READ';
        whole = search.ended === 'done';
        cutOff = search.ended === 'timeout';
      } catch {
        logStop = 'SOURCE_NOT_READ';
        state.unanswered += 1;
      }
      used += asked;
    }
    // A source that could not be read is not asked for the word either.
    if (logStop === 'SOURCE_NOT_READ') throw new RecordStop(logStop);
    if (logStop !== null) stopWith(new RecordStop(logStop));

    if (log !== null) {
      let held: HeldToLog | null = null;
      try {
        held = holdToLog(served.entries, log, whole);
      } catch (error) {
        if (!(error instanceof RecordStop)) throw error;
        stopWith(error.code === 'BUDGET_SPENT' && cutOff ? new RecordStop('SOURCE_NOT_READ') : error);
      }
      if (held) {
        out.laterWrites = held.laterWrites;
        for (const entry of out.entries) {
          const write = held.writes.get(entry.entry - 1);
          if (write) {
            entry.committedAt = write.committedAt;
            entry.transactionHash = write.transactionHash;
          }
        }
      }
    }

    // The record's word as it is today, read whatever the log's read came to: a word that is zero, or an earlier
    // entry's, fails on its own.
    let current: string;
    try {
      used += 1;
      current = String(await layer.reader.getRecord(row.recordKey)).toLowerCase();
    } catch {
      state.unanswered += 1;
      throw new RecordStop('SOURCE_NOT_READ');
    }
    state.unanswered = 0;
    if (!HEX32.test(current)) throw new RecordStop('SOURCE_NOT_READ');
    const last = served.entries[served.entries.length - 1];
    out.changedSince = current !== last.newWord;
    if (current === ZERO_WORD) throw new RecordStop('CURRENT_WORD_ZERO');
    if (served.entries.some((e) => e !== last && e.newWord === current)) throw new RecordStop('CURRENT_WORD_EARLIER');
    read = true;
  } catch (error) {
    if (error instanceof RecordStop) stopWith(error);
    else stopWith(new RecordStop('SOURCE_NOT_READ'));
  }
  // What the fields found stands beside what the log found: a field that fails is a failure whatever was read.
  if (fieldsStop) stopWith(fieldsStop);
  if (read && out.code === null) out.status = 'matches';
  out.requests = used;
  run.spent += used;
  run.left += Math.max(0, grant - used);
  return out;
}

/** The reveals the link serves, by record number, or what stands in their place. */
async function readReveals(input: SharedRecordCheckInputV1, rows: SharedRecordListRowV1[], handle: string): Promise<Map<number, FieldsGiven> | 'not-read'> {
  const onList = new Map(rows.map((row) => [row.number, row] as const));
  const out = new Map<number, FieldsGiven>();
  let after = 0;
  for (;;) {
    let raw: unknown;
    try {
      raw = await input.source.reveals!(after);
    } catch {
      return 'not-read';
    }
    if (!isPlain(raw) || !Array.isArray(raw.reveals) || !isPlain(raw.page)) throw new LinkStop('REVEALS_INVALID');
    const { next } = raw.page as { next?: unknown };
    let last = after;
    let lastEpoch = 0;
    for (const reveal of raw.reveals) {
      if (!isPlain(reveal) || !Number.isSafeInteger(reveal.number) || !Number.isSafeInteger(reveal.epoch) || typeof reveal.envelope !== 'string') throw new LinkStop('REVEALS_INVALID');
      const number = reveal.number as number;
      const epoch = reveal.epoch as number;
      // A record may have a reveal for each epoch of the link's key, served by number and then by epoch.
      if (number < last || (number === last && epoch <= lastEpoch)) throw new LinkStop('PAGING_NOT_FORWARD');
      if (number === after) throw new LinkStop('PAGING_NOT_FORWARD');
      last = number;
      lastEpoch = epoch;
      const row = onList.get(number);
      if (!row) throw new LinkStop('REVEAL_OFF_LIST');
      const seen = out.get(number);
      // The key in the address is one epoch's: the reveal of that epoch opens, and any other does not.
      if (seen?.kind === 'opened' && seen.disclosure !== null) continue;
      let disclosure: unknown | null = null;
      try {
        const opened = await openRevealV1({ envelope: reveal.envelope, linkKey: input.linkKey!, handle, epoch, recordKey: row.recordKey });
        if (opened.ok) disclosure = opened.disclosure;
      } catch {
        disclosure = null;
      }
      out.set(number, { kind: 'opened', disclosure, served: true });
    }
    if (next === null) break;
    if (!Number.isSafeInteger(next) || raw.reveals.length === 0 || (next as number) < last || (next as number) <= after) throw new LinkStop('PAGING_NOT_FORWARD');
    after = next as number;
  }
  return out;
}

const statusOf = (records: SharedRecordRecordCheckV1[], collection: SharedRecordCheckV1['collection']['status']): SharedRecordCheckStatusV1 => {
  if (collection === 'fails' || records.some((r) => r.status === 'fails')) return 'fails';
  if (collection !== 'matches' || records.length === 0 || records.some((r) => r.status !== 'matches')) return 'not-checked';
  return 'matches';
};

/**
 * Checks a trail link's answers against its address and the proof layer. Never throws for anything a host, a source
 * or a copy can do: each such thing is a result.
 *
 * The caller has already read the address (`readSharedRecordAddressV1`), asked what the handle answers as
 * (`sharedRecordAddressOpensV1`), and opened the link with its code. An address that does not open as a trail link
 * is not passed here.
 */
export async function checkSharedRecordV1(input: SharedRecordCheckInputV1): Promise<SharedRecordCheckV1> {
  const budget: SharedRecordCheckBudgetV1 = {
    recordRequests: input.budget?.recordRequests ?? SHARED_RECORD_CHECK_RECORD_REQUESTS_V1,
    runRequests: input.budget?.runRequests ?? SHARED_RECORD_CHECK_RUN_REQUESTS_V1,
    recordMs: input.budget?.recordMs ?? SHARED_RECORD_CHECK_RECORD_MS_V1,
  };
  const run: Run = { input, budget, left: Math.max(0, budget.runRequests), spent: 0, readers: new Map(), roots: new Map(), sources: new Map() };
  const result: SharedRecordCheckV1 = {
    schema: SHARED_RECORD_CHECK_SCHEMA_V1,
    status: 'not-checked',
    code: null,
    mode: input.full ? 'full' : 'default',
    collection: { status: 'not-checked', records: 0 },
    cover: null,
    reveal: null,
    fields: 'none',
    counts: { records: 0, matches: 0, fails: 0, notChecked: 0 },
    records: [],
    sources: [],
    requests: 0,
  };
  const stop = (code: SharedRecordLinkCodeV1): SharedRecordCheckV1 => {
    result.code = code;
    result.status = LINK_CODE_STATUS[code];
    if (result.status === 'fails') result.collection.status = 'fails';
    return result;
  };

  let manifest: ReadManifest;
  try {
    manifest = await readManifest(input.source);
  } catch (error) {
    return stop(error instanceof LinkStop ? error.code : 'MANIFEST_NOT_READ');
  }
  const { first, members, rows } = manifest;
  if (typeof first.reference === 'string' && typeof first.organization === 'string' && typeof first.sharedOn === 'string' && typeof first.link?.endsOn === 'string') {
    result.cover = { reference: first.reference, organization: first.organization, sharedOn: first.sharedOn, endsOn: first.link.endsOn };
  }
  const listAddress = input.handle !== null && hasListHandlePrefixV1(input.handle);
  if (rows === null || first.list === undefined) return stop(listAddress ? 'LINK_NOT_A_LIST' : 'LINK_HAS_NO_LIST');
  const list = first.list;
  result.collection.records = rows.length;
  result.counts.records = rows.length;
  result.reveal = { mode: list.reveal.mode, fields: [...list.reveal.fields], time: list.reveal.time };
  if (!sameTerms(first.reveal, list.reveal)) return stop('TERMS_DIFFER');
  if (input.handle !== null && !sharedRecordHandleNamesListV1(input.handle, list)) return stop('LIST_NOT_ADDRESS');
  if (!recordsAreList(members, rows)) return stop('RECORDS_NOT_LIST');
  result.collection.status = input.handle === null ? 'not-compared' : 'matches';

  // The fields: what each record is given to check, before any record is read.
  const reveals = revealsFieldsV1(list.reveal);
  let given: (number: number) => Promise<FieldsGiven>;
  if (!reveals) {
    given = async () => ({ kind: 'none' });
  } else if (input.source.disclosure) {
    result.fields = 'opened';
    given = async (number) => {
      try {
        const disclosure = await input.source.disclosure!(number);
        return { kind: 'opened', disclosure: disclosure ?? null, served: false };
      } catch {
        return { kind: 'not-read' };
      }
    };
  } else if (input.linkKey && input.source.reveals && input.handle !== null) {
    let read: Map<number, FieldsGiven> | 'not-read';
    try {
      read = await readReveals(input, rows, input.handle);
    } catch (error) {
      return stop(error instanceof LinkStop ? error.code : 'REVEALS_INVALID');
    }
    const all = read;
    result.fields = all === 'not-read' ? 'not-read' : 'opened';
    given = async (number) => (all === 'not-read' ? { kind: 'not-read' } : (all.get(number) ?? { kind: 'opened', disclosure: null, served: false }));
  } else {
    result.fields = 'not-opened';
    given = async () => ({ kind: 'not-opened' });
  }

  const kept: SharedRecordKeptV1['records'] | null = input.keep ? [] : null;
  const records: SharedRecordRecordCheckV1[] = new Array(rows.length);
  let next = 0;
  let done = 0;
  const worker = async () => {
    for (;;) {
      const at = next;
      next += 1;
      if (at >= rows.length) return;
      const row = rows[at];
      let record: SharedRecordRecordCheckV1;
      try {
        record = await checkRecord(run, row, await given(row.number), kept);
      } catch {
        record = { ...emptyRecord(row), code: 'SOURCE_NOT_READ' };
      }
      records[at] = record;
      done += 1;
      try {
        input.onRecord?.(record, { done, of: rows.length });
      } catch {
        // a listener's own error is not the check's
      }
      if (input.pause) await input.pause().catch(() => undefined);
    }
  };
  const inFlight = Math.max(1, Math.min(8, Math.floor(input.inFlight ?? 1)));
  await Promise.all(Array.from({ length: Math.min(inFlight, rows.length) }, worker));

  result.records = records;
  result.counts.matches = records.filter((r) => r.status === 'matches').length;
  result.counts.fails = records.filter((r) => r.status === 'fails').length;
  result.counts.notChecked = records.filter((r) => r.status === 'not-checked').length;
  result.requests = run.spent;
  const sources = new Map<string, SharedRecordCheckV1['sources'][number]>();
  for (const row of rows) {
    const key = `${row.chainId}:${row.contractAddress}`;
    const at = sources.get(key);
    if (at) at.records += 1;
    else sources.set(key, { chainId: row.chainId, contractAddress: row.contractAddress, source: run.readers.get(key)?.source ?? null, records: 1 });
  }
  result.sources = [...sources.values()];
  result.status = statusOf(records, result.collection.status === 'not-compared' ? 'matches' : result.collection.status);
  if (kept) {
    const byNumber = new Map(kept.map((k) => [k.number, k] as const));
    result.kept = {
      manifest: { ...first, members, page: { after: 0, next: null } },
      records: rows.map((row) => byNumber.get(row.number) ?? { number: row.number, sealHistory: null, disclosure: null }),
      fields: result.fields === 'not-read' ? 'not-opened' : result.fields,
    };
  }
  return result;
}
