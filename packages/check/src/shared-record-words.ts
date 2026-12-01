/**
 * Every new sentence the checker says about a Shared Record link with a list of records and about a kept copy of
 * one (ADR 0021, the one check). They are in one file so the words card of the change that adds them, and any
 * change to them after it, is this file and nothing else. Pure: no I/O.
 *
 * Sentences already registered are said from where they live and are not repeated here: the link and code
 * prompts and the key sentences (`open.ts`), the boundary of a check of seals and the line for the proof layer
 * (`report.ts`).
 *
 * A handle, a code, a key and a session are never part of a sentence. A host is: the reader chose to open it.
 */
import type { SharedRecordLinkCodeV1, SharedRecordRecordCodeV1 } from '@pacspace/shared';

const plural = (n: number, one: string, many: string) => (n === 1 ? one : many);
const records = (n: number) => `${n} ${plural(n, 'record', 'records')}`;

export const SHARED_RECORD_WORDS = {
  // ---- before the code is asked for

  /** The origin every request of this run goes to. */
  readingFrom: (origin: string) => `Reading this link from ${origin}.`,
  /** Said before the code is asked for and again beside the result, when the origin is not one of PacSpace's. */
  notPacSpace: (origin: string) => `${origin} is not a PacSpace address. A code you type is sent to it, and a result here does not show who made the link.`,
  /** Said with the code prompt. A refused code is never sent again by this run. */
  codeOnce: (host: string) => `The code is sent to ${host} once. Five wrong codes stop this link's code for everyone, so a code it refuses is not sent again.`,
  /** No code was typed or found in the file given. Nothing was sent. */
  noCode: 'No code was given, so the link was not opened.',
  /** The link's host answered 429 to opening it. */
  openLimited: (host: string, seconds: number | null) =>
    seconds === null
      ? `${host} is limiting how often this link can be opened. Wait, then run this again.`
      : `${host} is limiting how often this link can be opened. Wait ${seconds} ${plural(seconds, 'second', 'seconds')}, then run this again.`,
  /** A `csl1_` address that its host answers as any other kind of link. Exit code 1. */
  notAListLink: 'This address names a list of records, and its host answered it as another kind of link. It fails the check.',
  /** A trail link made before lists. Exit code 3; no code is asked for. */
  noList: 'This link was made before links carried a list of their records, so there is no list to check its records against. It was not checked.',
  /** `--full` over JSON-RPC. */
  fullNeedsMirror: "--full reads a contract's whole log from a mirror. Use it without --rpc.",
  /** `open --full` on a link to one record. */
  fullOnlyForList: 'With open, --full is used only with a link to a list of records.',
  /** `--html` beside `--json`'s own report is fine; `--copy` when the link gave nothing to keep. */
  copyNotSaved: 'No copy was saved, because the link did not serve a list that could be kept.',
  /** A kept copy of a link with `--offline`. */
  copyOffline: 'A copy of a link is checked against the proof layer, so it was not checked offline. Run this again without --offline.',
  copyNotRead: 'This is not a copy of a link this version can read.',
  /** `--link-file` given with a copy, and the address in it does not name a list of records. */
  copyAddress: 'The link given with this copy is not the address of a link with a list of records.',
  /** An option of a single record's file given with a copy of a link. */
  copyOption: (flag: string) => `${flag} is not used with a copy of a link.`,
  /** `--link-file` with a file that is not a copy of a link. */
  linkFileOnlyForCopy: '--link-file is used with open, or with a copy of a link.',
  savedCopy: (path: string) =>
    `Saved a copy to ${path}. It holds the revealed fields in clear. Check it again at any time with: npx @pacspace-io/check ${path}`,
  savedCopyNoFields: (path: string) => `Saved a copy to ${path}. Check it again at any time with: npx @pacspace-io/check ${path}`,
  progress: (done: number, of: number) => `Checked ${done} of ${records(of)}.`,

  // ---- the report's facts

  title: 'PacSpace link check',
  labels: {
    host: 'Link host',
    readFrom: 'Read from',
    reference: 'Reference',
    sharedBy: 'Shared by',
    sharedOn: 'Shared on',
    records: 'Records',
    proofLayer: 'Proof layer',
  },
  /** The cover is PacSpace's report: nothing in it is held to the address. */
  coverNote: 'The reference, who shared this link and when are as its host reports them. The check does not cover them.',
  proofLayerLine: (chainId: number, contract: string, source: string | null) =>
    source === null ? `network ${chainId}, contract ${contract}, not read` : `network ${chainId}, contract ${contract}, read from ${source}`,

  // ---- the collection

  listMatches: (n: number) =>
    n === 1
      ? "This link's address names a list of 1 record. The list served is that list, and the record served is the one on it."
      : `This link's address names a list of ${n} records. The list served is that list, and the records served are the ones on it.`,
  listNotCompared: (n: number) =>
    `This copy lists ${records(n)}. No link was given with it, so its list was not compared with a link's address. Pass the link with --link-file to compare it.`,

  // ---- the result line. It never says every record matches while one is not checked.

  // A list of one record says the registered lines for one record.
  allMatch: (n: number) => (n === 1 ? 'Compared with the proof layer for this record: it matches.' : `Compared with the proof layer: all ${n} records match.`),
  someFail: (failed: number, n: number) =>
    n === 1
      ? 'Compared with the proof layer for this record: it does not match.'
      : `Compared with the proof layer: ${failed} of ${n} records ${plural(failed, 'does', 'do')} not match.`,
  /** No record fails and at least one was not checked. */
  someNotChecked: (matched: number, notChecked: number, n: number) =>
    n === 1
      ? 'Compared with the proof layer for this record: it was not checked.'
      : matched === 0
        ? `Compared with the proof layer: none of the ${n} records was checked.`
        : `Compared with the proof layer: ${matched} of ${n} records ${plural(matched, 'matches', 'match')}. ${notChecked} ${plural(notChecked, 'was', 'were')} not checked.`,
  /** At least one record fails and at least one was not checked: a list of two or more. */
  failedAndNotChecked: (failed: number, notChecked: number, n: number) =>
    `Compared with the proof layer: ${failed} of ${n} records ${plural(failed, 'does', 'do')} not match, and ${notChecked} ${plural(notChecked, 'was', 'were')} not checked.`,
  /** The default check's stated limit, said with a result that passed without `--full`. */
  spanLimit:
    "Each record's writes were read back to its first write. A record that was set back to empty and written again before that first write is shown only by --full, which reads the contract's whole log.",

  // ---- one record

  recordFails: (number: number, why: string) => `Record ${number}: does not match. ${why}`,
  recordNotChecked: (number: number, why: string) => `Record ${number}: not checked. ${why}`,
  /** A record that moved on after it was served. Reported, never a failure. */
  changedSince: (number: number, later: number) =>
    later > 0
      ? `Record ${number} has changed since what this link served: ${later} later ${plural(later, 'write is', 'writes are')} on the proof layer. Its entries up to its close match what was committed.`
      : `Record ${number} has changed since what this link served. Its entries up to its close match what was committed.`,
  afterClose: (number: number, entries: number) =>
    `Record ${number}: ${entries} ${plural(entries, 'entry', 'entries')} after its close ${plural(entries, 'was', 'were')} served and checked the same way. ${plural(entries, 'It is', 'They are')} not part of this link's list.`,
  committingAfterClose: (number: number, entries: number) =>
    `Record ${number}: ${entries} ${plural(entries, 'entry', 'entries')} after its close ${plural(entries, 'is', 'are')} still being committed.`,
  recordsNotListed: (count: number) => `${count} more ${plural(count, 'record is', 'records are')} not listed here. --json lists them all.`,
  /** Each entry's time on the proof layer. */
  committedHeading: 'When each entry was committed on the proof layer:',
  committedLine: (number: number, entry: number, when: string) => `Record ${number}, entry ${entry}: committed ${when}`,
  committedNotListed: (count: number) => `${count} more ${plural(count, 'entry is', 'entries are')} not listed here. --json lists them all.`,

  // ---- revealed fields

  /** A copy kept when the fields were not opened. */
  copyFieldsNotKept: 'This link reveals fields, and this copy was kept without them.',
  fieldsNotRead: "This link reveals fields, and they could not be read from the link's host, so none are shown.",
  fieldsOpened: (n: number) =>
    n === 1
      ? "The revealed fields of 1 record were opened on this machine. Each shown field was checked against its entry's seal."
      : `The revealed fields of ${n} records were opened on this machine. Each shown field was checked against its entry's seal.`,
  revealedHeading: (number: number) => `Record ${number}, revealed fields`,
} as const;

const NOT_A_FORM = 'What the link served is not in a form this version reads. It fails the check.';
const NOT_ITS_LIST = "The list served is not the one this link's address names. It fails the check.";

/** Why a link failed or was not checked, by its code. */
export const LINK_CODE_WORDS: Record<SharedRecordLinkCodeV1, string> = {
  LINK_NOT_A_LIST: SHARED_RECORD_WORDS.notAListLink,
  MANIFEST_INVALID: NOT_A_FORM,
  LIST_ON_LATER_PAGE: NOT_A_FORM,
  LIST_INVALID: 'The list served is not a list this version reads. It fails the check.',
  PAGING_NOT_FORWARD: 'The pages served do not follow one another. It fails the check.',
  TERMS_DIFFER: NOT_ITS_LIST,
  LIST_NOT_ADDRESS: NOT_ITS_LIST,
  RECORDS_NOT_LIST: 'The records served are not the records on the list. It fails the check.',
  REVEALS_INVALID: 'The revealed fields served are not in a form this version reads. It fails the check.',
  REVEAL_OFF_LIST: 'Revealed fields were served for a record that is not on the list. It fails the check.',
  LINK_HAS_NO_LIST: SHARED_RECORD_WORDS.noList,
  MANIFEST_NOT_READ: 'The link could not be read, so nothing was checked.',
};

const entryOf = (entry: number | null) => (entry === null ? 'An entry' : `Entry ${entry}`);

/**
 * Why one record failed or was not checked, by its code. `entry` is the entry the code names, counted from 1;
 * `requests` is what the record itself asked of the proof layer, which tells a record that lived past its own
 * budget from one the run had nothing left for.
 */
export function recordCodeWords(code: SharedRecordRecordCodeV1, entry: number | null, context: { chainId: number; full: boolean; requests: number }): string {
  switch (code) {
    case 'HISTORY_NOT_SERVED':
      return 'Its history was not served.';
    case 'HISTORY_INVALID':
      return 'The history served for it is not whole, or was changed.';
    case 'HISTORY_OTHER_RECORD':
      return "The history served for it is another record's.";
    case 'ENTRY_MISSING':
      return `${entryOf(entry)} is missing from what was served.`;
    case 'ENTRY_NOT_COMMITTED':
      return `${entryOf(entry)} is not yet committed.`;
    case 'ENTRY_FAILED':
      return `${entryOf(entry)} does not match what was committed.`;
    case 'CLOSE_SEAL_DIFFERS':
      return 'Its closing entry is not the one the list names.';
    case 'ENTRY_NOT_WRITTEN':
      return `${entryOf(entry)} has no write on the proof layer.`;
    case 'WRITE_NOT_SERVED':
      return 'The proof layer holds a write among its entries that was not served.';
    case 'WRITE_BEFORE_FIRST':
      return 'The proof layer holds writes of this record from before its first entry.';
    case 'RECORD_SET_BACK':
      return 'A later write on the proof layer set the record back.';
    case 'CURRENT_WORD_ZERO':
      return 'The record on the proof layer today is empty.';
    case 'CURRENT_WORD_EARLIER':
      return 'The record on the proof layer today is at an earlier entry.';
    case 'REVEAL_MISSING':
      return 'The link reveals fields and none were served for it.';
    case 'REVEAL_NOT_OPENED':
      return "Its revealed fields didn't open with this link's key.";
    case 'FIELDS_DO_NOT_MATCH':
      return "Its revealed fields do not match its entries' seals.";
    case 'HISTORY_NOT_READ':
      return 'Its history could not be read.';
    case 'LAYOUT_NOT_READ':
      return 'It was written under a record layout this version does not read.';
    case 'SOURCE_UNKNOWN':
      return `The checker has no address for its network (${context.chainId}). Pass one with --source <url>.`;
    case 'SOURCE_NOT_READ':
      return 'The proof layer source did not answer.';
    case 'BUDGET_SPENT':
      return context.full || context.requests === 0
        ? 'The run reached the most it asks of the proof layer.'
        : "The record lived longer than this read reaches. --full reads the contract's whole log.";
    case 'LOG_PAST_BOUNDS':
      return "The contract's log holds more than this checker reads in one run.";
    case 'REVEALS_NOT_READ':
      return 'Its revealed fields could not be read.';
    case 'ROOT_NOT_READ':
      return 'What its revealed fields are checked against could not be read from the proof layer.';
  }
}
