import {
  buildSharedRecordCopyV1,
  checkSharedRecordV1,
  createMirrorNodeRecordChainReader,
  createRpcRecordChainReader,
  getPublishedLayoutRegistry,
  MIRROR_NODE_BY_CHAIN,
  readDisclosureFragmentV1,
  SharedRecordAnswerError,
  SHARED_RECORD_COPY_MAX_BYTES_V1,
  sharedRecordCopySourceV1,
  sharedRecordPacedFetchV1,
  type SharedRecordAddressV1,
  type SharedRecordCheckV1,
  type SharedRecordCopyV1,
  type SharedRecordPaceOptionsV1,
  type SharedRecordProofLayerV1,
  type SharedRecordSourceV1,
} from '@pacspace/shared';
import { CHECKER_NAME, CHECKER_VERSION, type CheckOptions } from './check';
import type { CliIo } from './cli';
import {
  bodyWithin,
  escapeHtml,
  hostUnreachableSentence,
  NO_KEY_SENTENCE,
  OpenStop,
  refusalOfBody,
  retryAfterSecondsOf,
  savedReportSentence,
  withoutControls,
  writeNew,
  type Refusal,
} from './open-io';
import { committedWhen, dayOfUtc, SEALS_BOUNDARY_SENTENCE, WRITES_LISTED_MAX } from './report';
import { LINK_CODE_WORDS, recordCodeWords, SHARED_RECORD_WORDS as W } from './shared-record-words';

/**
 * A Shared Record link with a list of records (ADR 0021), read from its host and checked by the one check the
 * Shared Record page runs (`checkSharedRecordV1`), and a kept copy of one checked again.
 *
 * Every request for a link goes to one origin, and no redirect is followed. The code goes to that origin's open
 * route once: a code it refuses is never sent again, because five wrong codes stop the link's code for everyone.
 * The session it answers with is a bearer token kept in memory, sent only to that origin, and signed out when the
 * run ends. The part of the address after `#` never leaves this machine.
 */

// ------------------------------------------------------------------ which origin is asked

/** The key host serves files only, so its links are read from the app host: the one pair built in. Production's. */
export const KEY_HOST = 'records.pacspace.io';
export const KEY_HOST_READS_FROM = 'https://app.pacspace.io';

export interface LinkOrigin {
  /** The host in the address the reader gave. */
  addressHost: string;
  /** The origin every request goes to. */
  origin: string;
  host: string;
  /** Whether that origin is PacSpace's. Any other is named as not PacSpace's before the code and beside the result. */
  pacspace: boolean;
}

export function linkOriginOf(address: Pick<SharedRecordAddressV1, 'host' | 'origin'>): LinkOrigin {
  const origin = address.host === KEY_HOST ? KEY_HOST_READS_FROM : address.origin;
  return { addressHost: address.host, origin, host: new URL(origin).host, pacspace: origin === KEY_HOST_READS_FROM };
}

// ------------------------------------------------------------------ the proof layer

/** How a report names an RPC endpoint: its origin, never its path or query, where a key may sit. */
function rpcNameOf(rpc: string): string {
  try {
    return new URL(rpc).origin;
  } catch {
    return 'an RPC endpoint';
  }
}

export interface ProofLayerOptions {
  source: CheckOptions['source'];
  full: boolean;
  timeoutMs: number | undefined;
  fetchImpl: typeof fetch | undefined;
  /** The pace's clock and wait, when the run is given its own. */
  pace?: Pick<SharedRecordPaceOptionsV1, 'now' | 'sleep'>;
}

/** The pace's clock and wait as a run's `io` gives them: timers and the machine's clock unless it does. */
export const paceOf = (io: Pick<CliIo, 'now' | 'sleep'>): ProofLayerOptions['pace'] => ({
  ...(io.now ? { now: () => io.now!().getTime() } : {}),
  ...(io.sleep ? { sleep: io.sleep } : {}),
});

/**
 * The reader for a row's network and contract, or null when the checker has no source for that network.
 *
 * Every mirror reader of a run asks through one paced `fetch`, so the run starts no more than the check's pace of
 * requests a second to one source, whichever contract or record asked. An RPC endpoint is the reader's own, named
 * with `--rpc`, and is asked as its answers come.
 */
export function proofLayerFor(options: ProofLayerOptions): (chain: { chainId: number; contractAddress: string }) => SharedRecordProofLayerV1 | null {
  const paced = sharedRecordPacedFetchV1(options.fetchImpl, options.pace);
  return ({ chainId, contractAddress }) => {
    const { source } = options;
    try {
      if (typeof source === 'object') {
        return { reader: createRpcRecordChainReader({ rpcUrl: source.rpc, contractAddress, chainId, timeoutMs: options.timeoutMs }), source: rpcNameOf(source.rpc) };
      }
      const mirrorBaseUrl = source === undefined || source === 'mirror' ? MIRROR_NODE_BY_CHAIN[chainId] : source;
      if (!mirrorBaseUrl || mirrorBaseUrl === 'offline') return null;
      return {
        reader: createMirrorNodeRecordChainReader({
          mirrorBaseUrl,
          chainId,
          contractAddress,
          timeoutMs: options.timeoutMs,
          fetchImpl: paced,
          // --full reads the contract's whole log once and holds every record of it to that one read.
          keepLogPages: options.full,
        }),
        source: mirrorBaseUrl.replace(/\/+$/, ''),
      };
    } catch {
      return null;
    }
  };
}

// ------------------------------------------------------------------ the link's host

/** One answer of the link's host is read no further than this: twice the most a link's reveals come to. */
export const LINK_ANSWER_MAX_BYTES = 16 * 1024 * 1024;
/** Everything a run reads from the link's host: what a kept copy may hold. */
export const LINK_RUN_MAX_BYTES = SHARED_RECORD_COPY_MAX_BYTES_V1;
/** At most four requests a second to the link's host, under its limit of 300 a minute. */
export const LINK_GAP_MS = 250;
/** A 429 from the link's host is waited out this many times for one read, each wait no longer than a minute. */
export const LINK_WAITS = 3;
export const LINK_WAIT_MAX_MS = 60_000;
/** A read of the link's host, when `--timeout` is not given: a page of reveals is megabytes. */
export const LINK_TIMEOUT_MS = 30_000;

interface LinkAnswer {
  status: number;
  /** The body as JSON, or null when it is not JSON. */
  json: unknown;
  refusal: Refusal;
  retryAfterSeconds: number | null;
}

interface LinkHost {
  /** One request, paced. Throws when the host does not answer, redirects, or answers past a size bound. */
  ask(path: string, init?: { method?: 'GET' | 'POST'; body?: unknown; bearer?: string }): Promise<LinkAnswer>;
  sleep(ms: number): Promise<void>;
}

function linkHostOf(base: string, io: CliIo, timeoutMs: number): LinkHost {
  const fetchImpl = io.fetchImpl ?? fetch;
  const sleep = io.sleep ?? ((ms: number) => new Promise<void>((done) => setTimeout(done, ms)));
  const clock = () => (io.now ? io.now().getTime() : Date.now());
  let turn: Promise<void> = Promise.resolve();
  let nextAt = 0;
  let readBytes = 0;
  // One request at a time through here, each no sooner than a gap after the one before it.
  const paced = () => {
    const mine = turn.then(async () => {
      const wait = nextAt - clock();
      if (wait > 0) await sleep(Math.min(wait, LINK_GAP_MS));
      nextAt = clock() + LINK_GAP_MS;
    });
    turn = mine.catch(() => undefined);
    return mine;
  };
  return {
    sleep,
    async ask(path, init = {}) {
      await paced();
      const headers: Record<string, string> = { Accept: 'application/json' };
      if (init.body !== undefined) headers['Content-Type'] = 'application/json';
      if (init.bearer) headers.Authorization = `Bearer ${init.bearer}`;
      const response = await fetchImpl(`${base}${path}`, {
        method: init.method ?? 'GET',
        headers,
        body: init.body === undefined ? undefined : JSON.stringify(init.body),
        redirect: 'error',
        signal: AbortSignal.timeout(timeoutMs),
      });
      const bytes = await bodyWithin(response, Math.min(LINK_ANSWER_MAX_BYTES, LINK_RUN_MAX_BYTES - readBytes));
      if (bytes === null) throw new Error('answer too large');
      readBytes += bytes.length;
      let json: unknown = null;
      try {
        json = JSON.parse(new TextDecoder('utf-8', { fatal: true }).decode(bytes));
      } catch {
        json = null;
      }
      const refusal = refusalOfBody(json);
      return { status: response.status, json, refusal, retryAfterSeconds: retryAfterSecondsOf(response, refusal) };
    },
  };
}

/** The link's answers as the check reads them, each asked with the session. */
function linkSourceOf(host: LinkHost, token: string): SharedRecordSourceV1 {
  const read = async (path: string): Promise<unknown> => {
    for (let waited = 0; ; waited += 1) {
      let answer: LinkAnswer;
      try {
        answer = await host.ask(path, { bearer: token });
      } catch {
        throw new SharedRecordAnswerError('unreachable');
      }
      if (answer.status === 200 && answer.json !== null) return answer.json;
      if (answer.status === 429 && waited < LINK_WAITS) {
        const seconds = answer.retryAfterSeconds ?? 2 ** waited;
        await host.sleep(Math.min(LINK_WAIT_MAX_MS, Math.max(1, seconds) * 1000));
        continue;
      }
      // Not found is the host saying this link has no such thing: a listed record it does not serve. Any other
      // answer, a session that ended or a link turned off among them, is a read that did not happen.
      throw new SharedRecordAnswerError(answer.status === 404 ? 'refused' : 'unreachable');
    }
  };
  return {
    page: (after) => read(`/record.json?v=2&after=${after}`),
    seals: (number) => read(`/members/${number}/seals`),
    reveals: (after) => read(`/reveals?after=${after}`),
  };
}

/** A bearer token as a header can carry it. */
const TOKEN = /^[\x21-\x7e]{16,1024}$/;

/**
 * A refusal ends the run. A limit is said in the checker's words with the wait the host names, exit code 3. Any
 * other refusal is said in the host's own sentence: exit code 2, or 3 when the host could not serve at all.
 */
function stopOn(answer: LinkAnswer, host: string): never {
  if (answer.status === 429) {
    throw new OpenStop(W.openLimited(host, answer.retryAfterSeconds === null ? null : Math.max(1, Math.ceil(answer.retryAfterSeconds))), 3);
  }
  if (answer.status >= 500 || !answer.refusal.message) throw new OpenStop(answer.refusal.message ?? hostUnreachableSentence(host), 3);
  throw new OpenStop(answer.refusal.message, 2);
}

// ------------------------------------------------------------------ the report

export const LINK_REPORT_SCHEMA = 'pacspace-check-link-report/v1' as const;

export interface LinkReport {
  schema: typeof LINK_REPORT_SCHEMA;
  checker: { name: string; version: string };
  /** Where the link was read from; null for a kept copy, which is read from its file. */
  link: { host: string; readFrom: string; pacspace: boolean } | null;
  /** True only when `exitCode` is 0: the list is the address's, or a copy's was not compared, and every record matches. */
  passed: boolean;
  check: Omit<SharedRecordCheckV1, 'kept'>;
  sentences: string[];
  /** 0 every record matches; 1 the link or a record fails; 3 the link or a record was not checked and none fails. */
  exitCode: 0 | 1 | 3;
}

const EXIT: Record<SharedRecordCheckV1['status'], LinkReport['exitCode']> = { matches: 0, fails: 1, 'not-checked': 3 };

/** At most this many records are listed under each heading of the text report; `--json` lists all. */
export const RECORDS_LISTED_MAX = 25;

function listed(lines: string[]): string[] {
  if (lines.length <= RECORDS_LISTED_MAX) return lines;
  return [...lines.slice(0, RECORDS_LISTED_MAX), W.recordsNotListed(lines.length - RECORDS_LISTED_MAX)];
}

/** The sentences of a link's check, in the order a report says them. */
export function linkSentences(check: SharedRecordCheckV1, link: LinkReport['link'], copy: boolean): string[] {
  const sentences: string[] = [];
  const n = check.collection.records;
  if (check.cover) sentences.push(W.coverNote);
  if (check.code !== null) {
    sentences.push(LINK_CODE_WORDS[check.code]);
  } else {
    sentences.push(check.collection.status === 'not-compared' ? W.listNotCompared(n) : W.listMatches(n));
    const { matches, fails, notChecked } = check.counts;
    if (fails > 0 && notChecked > 0) sentences.push(W.failedAndNotChecked(fails, notChecked, n));
    else if (fails > 0) sentences.push(W.someFail(fails, n));
    else if (notChecked > 0) sentences.push(W.someNotChecked(matches, notChecked, n));
    else sentences.push(W.allMatch(n));

    const full = check.mode === 'full';
    const why = (r: SharedRecordCheckV1['records'][number]) => recordCodeWords(r.code!, r.failedEntry, { chainId: r.chainId, full, requests: r.requests });
    sentences.push(...listed(check.records.filter((r) => r.status === 'fails').map((r) => W.recordFails(r.number, why(r)))));
    sentences.push(...listed(check.records.filter((r) => r.status === 'not-checked').map((r) => W.recordNotChecked(r.number, why(r)))));
    sentences.push(...listed(check.records.filter((r) => r.status === 'matches' && r.changedSince).map((r) => W.changedSince(r.number, r.laterWrites))));
    const after: string[] = [];
    for (const r of check.records) {
      const served = r.entries.filter((e) => e.afterClose).length;
      if (served > 0) after.push(W.afterClose(r.number, served));
      if (r.committingAfterClose > 0) after.push(W.committingAfterClose(r.number, r.committingAfterClose));
    }
    sentences.push(...listed(after));

    if (check.fields === 'not-opened') sentences.push(copy ? W.copyFieldsNotKept : NO_KEY_SENTENCE);
    else if (check.fields === 'not-read') sentences.push(W.fieldsNotRead);
    else if (check.fields === 'opened') {
      const shown = check.records.filter((r) => r.fields.status === 'matches' && r.fields.entries.length > 0).length;
      if (shown > 0) sentences.push(W.fieldsOpened(shown));
    }
    if (check.status === 'matches') {
      sentences.push(SEALS_BOUNDARY_SENTENCE);
      if (!full) sentences.push(W.spanLimit);
    }
  }
  if (link && !link.pacspace) sentences.push(W.notPacSpace(link.readFrom));
  return sentences;
}

export function buildLinkReport(check: SharedRecordCheckV1, link: LinkReport['link'], copy: boolean): LinkReport {
  const { kept: _kept, ...rest } = check;
  void _kept;
  const exitCode = EXIT[check.status];
  return {
    schema: LINK_REPORT_SCHEMA,
    checker: { name: CHECKER_NAME, version: CHECKER_VERSION },
    link,
    passed: exitCode === 0,
    check: rest,
    sentences: linkSentences(check, link, copy),
    exitCode,
  };
}

function factsOf(report: LinkReport): Array<[string, string]> {
  const { check, link } = report;
  const facts: Array<[string, string]> = [];
  if (link) {
    facts.push([W.labels.host, link.host]);
    if (link.readFrom !== `https://${link.host}`) facts.push([W.labels.readFrom, link.readFrom]);
  }
  if (check.cover) {
    facts.push([W.labels.reference, withoutControls(check.cover.reference)]);
    facts.push([W.labels.sharedBy, withoutControls(check.cover.organization)]);
    facts.push([W.labels.sharedOn, `${dayOfUtc(check.cover.sharedOn)} (UTC)`]);
  }
  if (check.code === null) facts.push([W.labels.records, String(check.collection.records)]);
  for (const source of check.sources) facts.push([W.labels.proofLayer, W.proofLayerLine(source.chainId, source.contractAddress, source.source)]);
  return facts;
}

/** When each entry through a record's close was committed, as far as the text report lists them. */
function committedLines(check: SharedRecordCheckV1): string[] {
  const all: string[] = [];
  for (const record of check.records) {
    for (const entry of record.entries) {
      if (!entry.afterClose && entry.committedAt) all.push(W.committedLine(record.number, entry.entry, committedWhen(entry.committedAt)));
    }
  }
  if (all.length === 0) return [];
  const lines = [W.committedHeading, ...all.slice(0, WRITES_LISTED_MAX)];
  if (all.length > WRITES_LISTED_MAX) lines.push(W.committedNotListed(all.length - WRITES_LISTED_MAX));
  return lines;
}

/** The revealed fields that matched, by record: each value as JSON, so no control character reaches the screen. */
function revealedOf(check: SharedRecordCheckV1): Array<{ number: number; entries: SharedRecordCheckV1['records'][number]['fields']['entries'] }> {
  return check.records.filter((r) => r.fields.status === 'matches' && r.fields.entries.length > 0).map((r) => ({ number: r.number, entries: r.fields.entries }));
}

const notShown = (k: number) => `${k} ${k === 1 ? 'field' : 'fields'} not shown.`;

/** The report as the terminal prints it: labeled facts in a column, the sentences, each entry's time, then the fields. */
export function renderLinkReport(report: LinkReport): string {
  const facts = factsOf(report);
  const width = Math.max(0, ...facts.map(([label]) => label.length));
  const lines = facts.map(([label, value]) => `${label.padEnd(width)}  ${value}`);
  if (lines.length > 0) lines.push('');
  lines.push(...report.sentences);
  const committed = committedLines(report.check);
  if (committed.length > 0) lines.push('', ...committed);
  for (const record of revealedOf(report.check)) {
    lines.push('', W.revealedHeading(record.number));
    for (const entry of record.entries) {
      lines.push(`Entry ${entry.entry}`);
      for (const field of entry.fields) lines.push(`  ${field.pointer}: ${JSON.stringify(field.value)}`);
      if (entry.withheld > 0) lines.push(`  ${notShown(entry.withheld)}`);
    }
  }
  return `${lines.join('\n')}\n`;
}

/** The report as one page with no script and no network: the facts, the sentences, each entry's time and the fields. */
export function renderLinkHtml(input: { report: LinkReport; version: string; now: Date }): string {
  const { report } = input;
  const body: string[] = [
    `<h1>${escapeHtml(W.title)}</h1>`,
    '<table>',
    ...factsOf(report).map(([label, value]) => `<tr><th>${escapeHtml(label)}</th><td>${escapeHtml(value)}</td></tr>`),
    '</table>',
    ...report.sentences.map((sentence) => `<p>${escapeHtml(sentence)}</p>`),
  ];
  const committed = committedLines(report.check);
  if (committed.length > 0) {
    body.push(`<h2>${escapeHtml(committed[0])}</h2>`, '<ul>', ...committed.slice(1).map((line) => `<li>${escapeHtml(line)}</li>`), '</ul>');
  }
  for (const record of revealedOf(report.check)) {
    body.push(`<h2>${escapeHtml(W.revealedHeading(record.number))}</h2>`);
    for (const entry of record.entries) {
      body.push(`<h3>Entry ${entry.entry}</h3>`, '<table>');
      for (const field of entry.fields) body.push(`<tr><th>${escapeHtml(field.pointer)}</th><td>${escapeHtml(JSON.stringify(field.value))}</td></tr>`);
      body.push('</table>');
      if (entry.withheld > 0) body.push(`<p>${escapeHtml(notShown(entry.withheld))}</p>`);
    }
  }
  body.push(`<footer>Made by ${CHECKER_NAME} ${escapeHtml(input.version)} on ${dayOfUtc(input.now.toISOString())} (UTC).</footer>`);
  return [
    '<!DOCTYPE html>',
    '<html lang="en">',
    '<head>',
    '<meta charset="utf-8">',
    `<meta http-equiv="Content-Security-Policy" content="default-src 'none'; style-src 'unsafe-inline'">`,
    '<meta name="referrer" content="no-referrer">',
    `<title>${escapeHtml(W.title)}</title>`,
    '<style>body{font-family:system-ui,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem;line-height:1.5}th{text-align:left;padding-right:1rem;vertical-align:top;font-weight:600}td{word-break:break-all}footer{margin-top:2rem;color:#555}</style>',
    '</head>',
    '<body>',
    ...body,
    '</body>',
    '</html>',
    '',
  ].join('\n');
}

// ------------------------------------------------------------------ the two runs

export interface LinkRunArgs {
  accessCodeFile: string | null;
  copy: string | null;
  html: string | null;
  source: CheckOptions['source'];
  full: boolean;
  timeoutMs: number | undefined;
  json: boolean;
}

/** Prints the report and writes what was asked for. The copy is written before the page, both as new private files. */
async function finish(io: CliIo, args: Pick<LinkRunArgs, 'copy' | 'html' | 'json'>, report: LinkReport, copy: { bytes: Uint8Array; fields: SharedRecordCopyV1['fields'] } | null): Promise<number> {
  io.stdout(args.json ? `${JSON.stringify(report, null, 2)}\n` : renderLinkReport(report));
  if (args.copy) {
    if (copy) {
      await writeNew(io, args.copy, copy.bytes);
      io.stderr(`${copy.fields === 'opened' ? W.savedCopy(args.copy) : W.savedCopyNoFields(args.copy)}\n`);
    } else {
      io.stderr(`${W.copyNotSaved}\n`);
    }
  }
  if (args.html) {
    const page = renderLinkHtml({ report, version: CHECKER_VERSION, now: io.now ? io.now() : new Date() });
    await writeNew(io, args.html, new TextEncoder().encode(page));
    io.stderr(`${savedReportSentence(args.html)}\n`);
  }
  return report.exitCode;
}

/** A line of progress for a long list, on stderr so `--json` stays whole. */
function progressOf(io: CliIo): (done: number, of: number) => void {
  return (done, of) => {
    if (of > RECORDS_LISTED_MAX && done < of && done % RECORDS_LISTED_MAX === 0) io.stderr(`${W.progress(done, of)}\n`);
  };
}

/**
 * Opens a link with a list of records and checks it. The caller has read the address, named the origin it asks,
 * and been answered that the handle is a trail link's. `askCode` is called once, after the link is known to serve.
 */
export async function runSharedRecordLink(input: {
  address: SharedRecordAddressV1;
  origin: LinkOrigin;
  args: LinkRunArgs;
  io: CliIo;
  askCode: (notice: string) => Promise<string | null>;
}): Promise<number> {
  const { address, origin, args, io } = input;
  if (args.full && typeof args.source === 'object') throw new OpenStop(W.fullNeedsMirror, 2);
  const host = linkHostOf(`${origin.origin}/api/v1/s/${encodeURIComponent(address.handle)}`, io, args.timeoutMs ?? LINK_TIMEOUT_MS);
  const ask = async (path: string, init?: Parameters<LinkHost['ask']>[1]): Promise<LinkAnswer> => {
    try {
      return await host.ask(path, init);
    } catch {
      throw new OpenStop(hostUnreachableSentence(origin.host), 3);
    }
  };

  // The link's state, before any code: a link that no longer serves is not asked for one.
  const state = await ask('');
  if (state.status !== 200) stopOn(state, origin.host);
  const serving = (state.json as { state?: unknown } | null)?.state;
  if (serving === 'off' || serving === 'ended') {
    // The host's own sentence for it, from a read it refuses before it looks for a session.
    const refused = await ask('/record.json?v=2');
    if (refused.status !== 200) stopOn(refused, origin.host);
  }
  // A link with a list answers as open, off or ended and nothing else.
  if (serving !== 'open') throw new OpenStop(LINK_CODE_WORDS.MANIFEST_INVALID, 1);

  const code = await input.askCode(W.codeOnce(origin.host));
  if (!code || !code.trim()) throw new OpenStop(W.noCode, 2);
  // Once. Whatever the answer, this code is not sent again.
  const opened = await ask('/open', { method: 'POST', body: { code: code.trim() } });
  if (opened.status !== 200) stopOn(opened, origin.host);
  const token = (opened.json as { token?: unknown } | null)?.token;
  if (typeof token !== 'string' || !TOKEN.test(token)) throw new OpenStop(hostUnreachableSentence(origin.host), 3);

  const linkKey = readDisclosureFragmentV1(`#${address.fragment}`);
  try {
    const progress = progressOf(io);
    const check = await checkSharedRecordV1({
      handle: address.handle,
      source: linkSourceOf(host, token),
      linkKey,
      layouts: getPublishedLayoutRegistry(),
      proofLayer: proofLayerFor({ source: args.source, full: args.full, timeoutMs: args.timeoutMs, fetchImpl: io.fetchImpl, pace: paceOf(io) }),
      full: args.full,
      inFlight: 4,
      keep: !!args.copy,
      onRecord: (_record, at) => progress(at.done, at.of),
      ...(io.sleep ? { sleep: io.sleep } : {}),
      ...(io.now ? { now: () => io.now!().getTime() } : {}),
    });
    const report = buildLinkReport(check, { host: origin.addressHost, readFrom: origin.origin, pacspace: origin.pacspace }, false);
    let copy: { bytes: Uint8Array; fields: SharedRecordCopyV1['fields'] } | null = null;
    if (args.copy && check.kept) {
      try {
        const built = buildSharedRecordCopyV1({ kept: check.kept, handle: address.handle });
        copy = { bytes: built.bytes, fields: built.copy.fields };
      } catch {
        copy = null;
      }
    }
    return await finish(io, args, report, copy);
  } finally {
    linkKey?.fill(0);
    // The session ends with the run. A host that does not answer leaves it to expire.
    await host.ask('/sign-out', { method: 'POST', bearer: token }).catch(() => undefined);
  }
}

/**
 * Checks a kept copy of a link again: every record against the proof layer, and the list against the link's
 * address only when the address is given again. Nothing is asked of the link's host.
 */
export async function runSharedRecordCopy(input: {
  copy: SharedRecordCopyV1;
  /** The address given again, already read; null when none was. */
  address: SharedRecordAddressV1 | null;
  args: Pick<LinkRunArgs, 'source' | 'full' | 'timeoutMs' | 'json'>;
  io: CliIo;
}): Promise<number> {
  const { args, io } = input;
  if (args.source === 'offline') throw new OpenStop(W.copyOffline, 2);
  if (args.full && typeof args.source === 'object') throw new OpenStop(W.fullNeedsMirror, 2);
  let read: ReturnType<typeof sharedRecordCopySourceV1>;
  try {
    read = sharedRecordCopySourceV1(input.copy, input.address ? input.address.handle : null);
  } catch {
    throw new OpenStop(W.copyAddress, 2);
  }
  const progress = progressOf(io);
  const check = await checkSharedRecordV1({
    handle: read.handle,
    source: read.source,
    layouts: getPublishedLayoutRegistry(),
    proofLayer: proofLayerFor({ source: args.source, full: args.full, timeoutMs: args.timeoutMs, fetchImpl: io.fetchImpl, pace: paceOf(io) }),
    full: args.full,
    inFlight: 4,
    onRecord: (_record, at) => progress(at.done, at.of),
    ...(io.sleep ? { sleep: io.sleep } : {}),
    ...(io.now ? { now: () => io.now!().getTime() } : {}),
  });
  return finish(io, { copy: null, html: null, json: args.json }, buildLinkReport(check, null, true), null);
}
