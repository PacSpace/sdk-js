/**
 * `shared-record/v2` (ADR 0021; records infrastructure plan, piece 2): what a link's reader reads at
 * `GET /api/v1/s/:handle/record.json?v=2` after the code, paged by record number.
 *
 * It is `shared-record/v1` without the parts that leave with the evaluator tooling and the live view (the link's
 * people and allowance, the answer terms, the response days, requests, acknowledgments, devices and the counts of
 * later joins), with what a check needs to hold a record to its link's address: on each record, where it is
 * committed and the seal it closed on, and, on the first page of a link with a list, the `list` itself (the reveal
 * terms, the salt and every row). A trail link made before fixed collections has no `list`.
 *
 * Built only by `buildSharedRecordV2`, an allowlist serializer as v1's is: every object is written key by key, and
 * `sharedRecordV2KeyProblems` walks the result against the exact key sets below. Nothing here names a person, the
 * reader's organisation, the workspace's own name for what is shared, a source, a label, a key id or an entity id.
 * A record key and a contract address are public on the proof layer, where a check reads them.
 */
import type { SharedRecordListRowV1, SharedRecordListV1, SharedRecordRevealTermsV1 } from './shared-record-list-v1';
import type { SharedRecordMemberV1, SharedRecordRuleV1 } from './shared-record-v1';

export const SHARED_RECORD_SCHEMA_V2 = 'shared-record/v2' as const;

/** Records per page, as v1's. */
export const SHARED_RECORD_PAGE_V2 = 50;

/** A record on the link: v1's member without `joinedAfterLink`, with where it is committed and what it closed on. */
export interface SharedRecordMemberV2 extends Omit<SharedRecordMemberV1, 'joinedAfterLink'> {
  recordKey: string;
  chainId: number;
  contractAddress: string;
  /** The 160-bit seal tag the record closed on. */
  lastSeal: string;
}

export interface SharedRecordV2 {
  schema: typeof SHARED_RECORD_SCHEMA_V2;
  reference: string;
  organization: string;
  scope: string;
  previousScope: Array<{ scope: string; until: string }>;
  rule: SharedRecordRuleV1;
  sharedOn: string;
  link: { endsOn: string; extendedOn: string | null; opens: 'code' | 'email' };
  reveal: SharedRecordRevealTermsV1;
  /**
   * On the first page of a link with a list, and only there: the terms, the salt and every row the link's address
   * is the fingerprint of. Served as stored, never re-formed.
   */
  list?: SharedRecordListV1;
  members: SharedRecordMemberV2[];
  page: { after: number; next: number | null };
}

type KeySet = { required: readonly string[]; optional?: readonly string[] };

/** The exact key sets, by path (`[]` marks a list's items). */
export const SHARED_RECORD_V2_KEYS: Readonly<Record<string, KeySet>> = {
  '': {
    required: ['schema', 'reference', 'organization', 'scope', 'previousScope', 'rule', 'sharedOn', 'link', 'reveal', 'members', 'page'],
    optional: ['list'],
  },
  'previousScope[]': { required: ['scope', 'until'] },
  rule: { required: ['committedOn', 'last', 'changes'] },
  'rule.last': { required: ['on', 'what'] },
  'rule.changes[]': { required: ['on', 'what', 'reason'] },
  link: { required: ['endsOn', 'extendedOn', 'opens'] },
  reveal: { required: ['mode', 'fields', 'time'] },
  list: { required: ['reveal', 'salt', 'rows'] },
  'list.reveal': { required: ['mode', 'fields', 'time'] },
  'list.rows[]': { required: ['number', 'recordKey', 'chainId', 'contractAddress', 'lastSeq', 'lastSeal'] },
  'members[]': {
    required: ['number', 'openedOn', 'closedOn', 'entries', 'closedBy', 'lastSeq', 'joinedOn', 'removed', 'ruleVersion', 'recordKey', 'chainId', 'contractAddress', 'lastSeal'],
    optional: ['revealed', 'recordHashVersion', 'committedAt', 'writtenBy'],
  },
  'members[].removed': { required: ['on', 'reason'] },
  'members[].revealed': { required: ['on', 'later'] },
  'members[].writtenBy': { required: ['version', 'model', 'builtOn', 'runtime', 'guardrails'] },
  page: { required: ['after', 'next'] },
};

const isPlain = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Every key out of place in a payload, as `path.key`; empty when the payload holds exactly the allowed keys. */
export function sharedRecordV2KeyProblems(payload: unknown): string[] {
  const problems: string[] = [];
  const walk = (value: unknown, path: string) => {
    if (Array.isArray(value)) {
      for (const item of value) walk(item, `${path}[]`);
      return;
    }
    if (!isPlain(value)) return;
    const set = SHARED_RECORD_V2_KEYS[path];
    if (!set) {
      problems.push(`${path || '(root)'}: no object allowed here`);
      return;
    }
    const allowed = new Set([...set.required, ...(set.optional ?? [])]);
    for (const key of set.required) if (value[key] === undefined) problems.push(`${path ? `${path}.` : ''}${key}: missing`);
    for (const key of Object.keys(value)) {
      if (!allowed.has(key)) problems.push(`${path ? `${path}.` : ''}${key}: not allowed`);
      else walk(value[key], path ? `${path}.${key}` : key);
    }
  };
  walk(payload, '');
  return problems;
}

/** Thrown by the builder when its own output breaks the allowlist, which a spec pins as never happening. */
export class SharedRecordV2ShapeError extends Error {
  constructor(readonly problems: string[]) {
    super(`shared-record/v2 shape: ${problems.join('; ')}`);
  }
}

const termsOf = (t: SharedRecordRevealTermsV1): SharedRecordRevealTermsV1 => ({ mode: t.mode, fields: [...t.fields], time: t.time });
const rowOf = (r: SharedRecordListRowV1): SharedRecordListRowV1 => ({
  number: r.number,
  recordKey: r.recordKey,
  chainId: r.chainId,
  contractAddress: r.contractAddress,
  lastSeq: r.lastSeq,
  lastSeal: r.lastSeal,
});

/** Builds the payload key by key and refuses any shape outside the allowlist. */
export function buildSharedRecordV2(input: Omit<SharedRecordV2, 'schema'>): SharedRecordV2 {
  const payload: SharedRecordV2 = {
    schema: SHARED_RECORD_SCHEMA_V2,
    reference: input.reference,
    organization: input.organization,
    scope: input.scope,
    previousScope: input.previousScope.map((p) => ({ scope: p.scope, until: p.until })),
    rule: {
      committedOn: input.rule.committedOn,
      last: input.rule.last ? { on: input.rule.last.on, what: input.rule.last.what } : null,
      changes: input.rule.changes.map((c) => ({ on: c.on, what: c.what, reason: c.reason })),
    },
    sharedOn: input.sharedOn,
    link: { endsOn: input.link.endsOn, extendedOn: input.link.extendedOn, opens: input.link.opens },
    reveal: termsOf(input.reveal),
    members: input.members.map(memberOf),
    page: { after: input.page.after, next: input.page.next },
  };
  if (input.list !== undefined) payload.list = { reveal: termsOf(input.list.reveal), salt: input.list.salt, rows: input.list.rows.map(rowOf) };
  const problems = sharedRecordV2KeyProblems(payload);
  if (problems.length) throw new SharedRecordV2ShapeError(problems);
  return payload;
}

function memberOf(m: SharedRecordMemberV2): SharedRecordMemberV2 {
  const out: SharedRecordMemberV2 = {
    number: m.number,
    openedOn: m.openedOn,
    closedOn: m.closedOn,
    entries: m.entries,
    closedBy: m.closedBy,
    lastSeq: m.lastSeq,
    joinedOn: m.joinedOn,
    removed: m.removed ? { on: m.removed.on, reason: m.removed.reason } : null,
    ruleVersion: m.ruleVersion,
    recordKey: m.recordKey,
    chainId: m.chainId,
    contractAddress: m.contractAddress,
    lastSeal: m.lastSeal,
  };
  if (m.revealed !== undefined) out.revealed = m.revealed ? { on: m.revealed.on, later: m.revealed.later } : null;
  if (m.recordHashVersion !== undefined) out.recordHashVersion = m.recordHashVersion;
  if (m.committedAt !== undefined) out.committedAt = m.committedAt;
  if (m.writtenBy !== undefined) {
    out.writtenBy = m.writtenBy
      ? { version: m.writtenBy.version, model: m.writtenBy.model, builtOn: m.writtenBy.builtOn, runtime: m.writtenBy.runtime, guardrails: m.writtenBy.guardrails }
      : null;
  }
  return out;
}
