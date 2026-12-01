import {
  buildRecordLinkCopyV1,
  decryptDisclosureV1,
  readDisclosureFragmentV1,
  readSharedRecordAddressV1,
  RECORD_SEAL_HISTORY_SCHEMA_V1,
  sharedRecordAddressOpensV1,
  type RecordDisclosure,
  type RecordSealHistoryV1,
  type SharedRecordAnswersAsV1,
} from '@pacspace/shared';
import { CHECKER_NAME, CHECKER_VERSION, checkHistory, HistoryFileError, parseHistoryFile, type CheckOptions, type RevealedEntry } from './check';
import type { CliIo } from './cli';
import { bodyWithin, escapeHtml, firstLineOf, hostUnreachableSentence, NO_KEY_SENTENCE, OpenStop, refusalOf, refusalOfBody, savedReportSentence, writeNew } from './open-io';
import { dayOfUtc, renderReport, type CheckReport } from './report';
import { linkOriginOf, runSharedRecordLink } from './shared-record-link';
import { SHARED_RECORD_WORDS } from './shared-record-words';

export { hostUnreachableSentence, NO_KEY_SENTENCE, pathExistsSentence, savedReportSentence } from './open-io';

/**
 * `pacspace-check open` (ADR 0015 section 8, layer 2; L2g design D2; ADR 0021): reads a Shared Record link the
 * way the Shared Record does and checks what it serves.
 *
 * The address is read first, and the handle is the one in it, never one from an answer. Every request goes to one
 * origin: the link's own, or the app host for an address on the key host, which serves files only. That origin is
 * named before anything is asked of it, and named as not PacSpace's, before a code is asked for and again beside
 * the result, when it is not. No redirect is followed, and the part after # never leaves this machine.
 *
 * What the handle answers as decides the rest. A link with a list of records is checked record by record
 * (`shared-record-link.ts`). A link to one record has its revealed fields opened with the key after # and is
 * checked as a kept copy. The access code goes only to the route that takes it; it, the key and the session are
 * never printed or written.
 */

/** W-L2g-11 */
export const LINK_PROMPT = 'Paste the link, then press Enter:';
/** W-L2g-12 */
export const LINK_IN_ARGV_SENTENCE =
  'The link was given on the command line, where your shell history and other programs on this machine can see it. Next time, run open and paste the link when it asks.';
/** W-L2g-13 */
export const NOT_A_LINK_SENTENCE = 'This is not a PacSpace record link. A record link looks like https://<host>/c/<handle>/.';
/** W-L2g-14 */
export const ACCESS_CODE_PROMPT = 'This link asks for an access code. Type it, then press Enter:';
/** W-L2g-17 */
export const KEY_DOES_NOT_OPEN_SENTENCE = "The revealed fields didn't open with this link's key. Ask the sender for the whole link.";
/** W-L2g-18 */
export const REVEALED_HEADER = 'Revealed fields';
/** W-L2g-20 */
export const savedCopySentence = (path: string) => `Saved a kept copy to ${path}. Check it again at any time with: npx @pacspace-io/check ${path}`;
/** The Shared Record's approved count line. */
const notShown = (k: number) => `${k} ${k === 1 ? 'field' : 'fields'} not shown.`;

const STEP_UP_REQUIRED = 'CUSTOMER_LINK_STEP_UP_REQUIRED';
const LINK_NOT_FOUND = 'CUSTOMER_LINK_NOT_FOUND';

export interface OpenArgs {
  link: string | null;
  linkFile: string | null;
  accessCodeFile: string | null;
  copy: string | null;
  html: string | null;
  source: CheckOptions['source'];
  /** A link with a list of records only: read each contract's whole log. */
  full: boolean;
  timeoutMs: number | undefined;
  json: boolean;
}

class OpenUsageError extends Error {}

export function parseOpenArgs(argv: string[]): OpenArgs {
  const args: OpenArgs = { link: null, linkFile: null, accessCodeFile: null, copy: null, html: null, source: 'mirror', full: false, timeoutMs: undefined, json: false };
  const takeValue = (flag: string, index: number): string => {
    const value = argv[index + 1];
    if (value === undefined || value.startsWith('--')) throw new OpenUsageError(`${flag} needs a value.`);
    return value;
  };
  for (let index = 0; index < argv.length; index += 1) {
    const arg = argv[index];
    switch (arg) {
      case '--link-file':
        args.linkFile = takeValue(arg, index);
        index += 1;
        break;
      case '--access-code-file':
        args.accessCodeFile = takeValue(arg, index);
        index += 1;
        break;
      case '--copy':
        args.copy = takeValue(arg, index);
        index += 1;
        break;
      case '--html':
        args.html = takeValue(arg, index);
        index += 1;
        break;
      case '--source':
        args.source = takeValue(arg, index);
        index += 1;
        break;
      case '--rpc':
        args.source = { rpc: takeValue(arg, index) };
        index += 1;
        break;
      case '--full':
        args.full = true;
        break;
      case '--timeout': {
        const parsed = Number(takeValue(arg, index));
        if (!Number.isFinite(parsed) || parsed <= 0) throw new OpenUsageError('--timeout needs a number of milliseconds.');
        args.timeoutMs = parsed;
        index += 1;
        break;
      }
      case '--json':
        args.json = true;
        break;
      default:
        if (arg.startsWith('--')) throw new OpenUsageError(`Unknown option ${arg}.`);
        if (args.link !== null) throw new OpenUsageError('Pass one link.');
        args.link = arg;
    }
  }
  return args;
}

/** The revealed fields as the terminal shows them: each value as JSON, so no control character reaches the screen. */
export function renderRevealed(entries: RevealedEntry[]): string {
  const lines = [REVEALED_HEADER];
  for (const entry of entries) {
    lines.push(`Entry ${entry.entry}`);
    for (const field of entry.fields) lines.push(`  ${field.pointer}: ${JSON.stringify(field.value)}`);
    if (entry.withheld > 0) lines.push(`  ${notShown(entry.withheld)}`);
  }
  return `${lines.join('\n')}\n`;
}

/** The report as one page with no script and no network (W-L2g-23): the facts, the sentences and the revealed fields. */
export function renderOpenHtml(input: { report: CheckReport; revealed: RevealedEntry[]; version: string; now: Date; notice?: string | null }): string {
  const { report, revealed } = input;
  const facts: Array<[string, string]> = [
    ['Reference', report.record.reference],
    ['Fingerprint of this history', report.file.fingerprint ?? 'none'],
  ];
  if (report.source.compared) facts.push(['Proof layer', report.source.readsFrom]);
  const body: string[] = [
    '<h1>PacSpace record check</h1>',
    '<table>',
    ...facts.map(([label, value]) => `<tr><th>${escapeHtml(label)}</th><td>${escapeHtml(value)}</td></tr>`),
    '</table>',
    ...report.sentences.map((sentence) => `<p>${escapeHtml(sentence)}</p>`),
    ...(input.notice ? [`<p>${escapeHtml(input.notice)}</p>`] : []),
  ];
  if (revealed.length > 0) {
    body.push(`<h2>${REVEALED_HEADER}</h2>`);
    for (const entry of revealed) {
      body.push(`<h3>Entry ${entry.entry}</h3>`, '<table>');
      for (const field of entry.fields) {
        body.push(`<tr><th>${escapeHtml(field.pointer)}</th><td>${escapeHtml(JSON.stringify(field.value))}</td></tr>`);
      }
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
    '<title>PacSpace record check</title>',
    '<style>body{font-family:system-ui,sans-serif;max-width:52rem;margin:2rem auto;padding:0 1rem;line-height:1.5}th{text-align:left;padding-right:1rem;vertical-align:top;font-weight:600}td{word-break:break-all}footer{margin-top:2rem;color:#555}</style>',
    '</head>',
    '<body>',
    ...body,
    '</body>',
    '</html>',
    '',
  ].join('\n');
}

/**
 * What the handle answers as, before any code: `GET /api/v1/c/:handle`. Null when the host refuses the handle or
 * answers something that is not one of the three kinds; the caller decides what that means for its address.
 */
function answersAsOf(status: number, body: unknown): SharedRecordAnswersAsV1 | null {
  if (status !== 200 || !body || typeof body !== 'object' || Array.isArray(body)) return null;
  const answer = body as { subjectKind?: unknown; state?: unknown };
  if (answer.subjectKind === 'TRAIL') return 'trail';
  if (answer.state === 'retired') return 'balance';
  return 'record';
}

/** The first answer is a few hundred bytes; it is read no further than this. */
const FIRST_ANSWER_MAX_BYTES = 1024 * 1024;

export async function runOpen(argv: string[], io: CliIo): Promise<number> {
  let args: OpenArgs;
  try {
    args = parseOpenArgs(argv);
  } catch (error) {
    io.stderr(`${(error as Error).message}\n`);
    return 2;
  }
  let cookie: string | null = null;
  try {
    let linkText: string | null;
    if (args.link !== null) {
      io.stderr(`${LINK_IN_ARGV_SENTENCE}\n`);
      linkText = args.link;
    } else if (args.linkFile) {
      linkText = await firstLineOf(io, args.linkFile);
    } else {
      linkText = io.readLine ? await io.readLine({ prompt: LINK_PROMPT }) : null;
    }
    const address = readSharedRecordAddressV1(linkText);
    if (!address) throw new OpenStop(NOT_A_LINK_SENTENCE, 2);
    const origin = linkOriginOf(address);
    // Named before anything is asked of it, and before any code.
    io.stderr(`${SHARED_RECORD_WORDS.readingFrom(origin.origin)}\n`);
    const notice = origin.pacspace ? null : SHARED_RECORD_WORDS.notPacSpace(origin.origin);
    if (notice) io.stderr(`${notice}\n`);

    const fetchImpl = io.fetchImpl ?? fetch;
    const timeoutMs = args.timeoutMs ?? 10_000;
    const base = `${origin.origin}/api/v1/c/${encodeURIComponent(address.handle)}`;
    const request = async (tail: string, init: { method?: string; headers?: Record<string, string>; body?: string } = {}) => {
      const headers: Record<string, string> = { Accept: 'application/json', ...(init.headers ?? {}) };
      if (cookie) headers.Cookie = cookie;
      try {
        return await fetchImpl(`${base}${tail}`, { method: init.method ?? 'GET', headers, body: init.body, redirect: 'error', signal: AbortSignal.timeout(timeoutMs) });
      } catch {
        throw new OpenStop(hostUnreachableSentence(origin.host), 3);
      }
    };
    const stopWith = async (response: Response): Promise<never> => {
      const refusal = await refusalOf(response);
      if (refusal.message) throw new OpenStop(refusal.message, 2);
      throw new OpenStop(hostUnreachableSentence(origin.host), 3);
    };
    const codeOf = async (): Promise<string | null> =>
      args.accessCodeFile ? firstLineOf(io, args.accessCodeFile) : io.readLine ? io.readLine({ prompt: ACCESS_CODE_PROMPT, hidden: true }) : null;

    const first = await request('');
    let firstBody: unknown = null;
    try {
      const bytes = await bodyWithin(first, FIRST_ANSWER_MAX_BYTES);
      firstBody = bytes === null ? null : JSON.parse(new TextDecoder().decode(bytes));
    } catch {
      firstBody = null;
    }
    const answersAs = answersAsOf(first.status, firstBody);
    const listAddress = sharedRecordAddressOpensV1(address.handle, 'trail') === 'list';
    if (listAddress) {
      // An address that names a list opens as a link with one, or not at all.
      if (!first.ok) {
        const refusal = refusalOfBody(firstBody);
        throw refusal.message && first.status < 500 ? new OpenStop(refusal.message, 2) : new OpenStop(hostUnreachableSentence(origin.host), 3);
      }
      if (answersAs === null || sharedRecordAddressOpensV1(address.handle, answersAs) !== 'list') throw new OpenStop(SHARED_RECORD_WORDS.notAListLink, 1);
      return await runSharedRecordLink({
        address,
        origin,
        args,
        io,
        askCode: async (said) => {
          io.stderr(`${said}\n`);
          return codeOf();
        },
      });
    }
    // A trail link made before links carried a list: served until the switch, and never checked.
    if (answersAs === 'trail') throw new OpenStop(SHARED_RECORD_WORDS.noList, 3);
    if (args.full) throw new OpenStop(SHARED_RECORD_WORDS.fullOnlyForList, 2);

    // A link to one record, as before. Anything else the host answers is refused by the read below, in its own words.
    const key = readDisclosureFragmentV1(`#${address.fragment}`);
    let history = await request('/history', { headers: { 'X-Record-Entries': 'all' } });
    if (history.status === 401) {
      const refusal = await refusalOf(history.clone());
      if (refusal.code === STEP_UP_REQUIRED) {
        const code = await codeOf();
        if (!code || !code.trim()) throw new OpenStop(refusal.message ?? hostUnreachableSentence(origin.host), 2);
        const verified = await request('/access/verify', {
          method: 'POST',
          headers: { 'Content-Type': 'application/json' },
          body: JSON.stringify({ factor: 'ACCESS_HINT', value: code.trim() }),
        });
        if (!verified.ok) await stopWith(verified);
        const setCookie = verified.headers.getSetCookie?.()[0] ?? verified.headers.get('set-cookie') ?? '';
        cookie = setCookie.split(';')[0].trim() || null;
        history = await request('/history', { headers: { 'X-Record-Entries': 'all' } });
      }
    }
    if (!history.ok) await stopWith(history);
    let sealHistory: RecordSealHistoryV1;
    try {
      sealHistory = (await history.json()) as RecordSealHistoryV1;
    } catch {
      throw new OpenStop(NOT_A_LINK_SENTENCE, 2);
    }
    if (!sealHistory || sealHistory.schema !== RECORD_SEAL_HISTORY_SCHEMA_V1) throw new OpenStop(NOT_A_LINK_SENTENCE, 2);

    let disclosure: RecordDisclosure | null = null;
    const answer = await request('/disclosure');
    if (answer.ok) {
      const envelope = ((await answer.json().catch(() => null)) as { envelope?: unknown } | null)?.envelope;
      if (typeof envelope === 'string') {
        if (!key) throw new OpenStop(NO_KEY_SENTENCE, 2);
        const opened = await decryptDisclosureV1({ envelope, key, handle: address.handle });
        if (!opened.ok) throw new OpenStop(KEY_DOES_NOT_OPEN_SENTENCE, 2);
        disclosure = opened.disclosure as RecordDisclosure;
      }
    } else if (answer.status !== 404 || (await refusalOf(answer.clone())).code !== LINK_NOT_FOUND) {
      await stopWith(answer);
    }
    key?.fill(0);

    let copy: Awaited<ReturnType<typeof buildRecordLinkCopyV1>>;
    try {
      copy = await buildRecordLinkCopyV1({ sealHistory, disclosure });
    } catch {
      throw new OpenStop(KEY_DOES_NOT_OPEN_SENTENCE, 2);
    }
    let revealed: RevealedEntry[] = [];
    const report = await checkHistory(parseHistoryFile(new TextDecoder().decode(copy.bytes)), {
      source: args.source,
      timeoutMs: args.timeoutMs,
      fetchImpl: io.fetchImpl,
      onRevealed: (entries) => {
        revealed = entries;
      },
    });

    if (args.json) {
      const link = { host: origin.addressHost, readFrom: origin.origin, pacspace: origin.pacspace };
      io.stdout(`${JSON.stringify({ ...report, revealedFields: revealed, link }, null, 2)}\n`);
    } else {
      io.stdout(renderReport(report));
      // Beside the result, as before the code.
      if (notice) io.stdout(`${notice}\n`);
      if (revealed.length > 0) io.stdout(`\n${renderRevealed(revealed)}`);
    }
    if (args.copy) {
      await writeNew(io, args.copy, copy.bytes);
      io.stderr(`${savedCopySentence(args.copy)}\n`);
    }
    if (args.html) {
      const page = renderOpenHtml({ report, revealed, version: CHECKER_VERSION, now: io.now ? io.now() : new Date(), notice });
      await writeNew(io, args.html, new TextEncoder().encode(page));
      io.stderr(`${savedReportSentence(args.html)}\n`);
    }
    return report.exitCode;
  } catch (error) {
    if (error instanceof OpenStop) {
      io.stderr(`${error.message}\n`);
      return error.exitCode;
    }
    if (error instanceof HistoryFileError) {
      io.stderr(`${error.message}\n`);
      return 2;
    }
    io.stderr(`The check could not run: ${(error as Error).message}\n`);
    return 2;
  } finally {
    cookie = null;
  }
}
