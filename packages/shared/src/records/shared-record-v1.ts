/**
 * `shared-record/v1` (records prototype build, R5; "Neutrality on every reader surface"; D-3, D-21, D-43, D-44):
 * the neutral payload a trail link's reader reads, `GET /api/v1/s/:handle/record.json`, paged by member number.
 *
 * Built only by `buildSharedRecordV1`, an allowlist serializer: every object is written key by key from typed
 * input, and `sharedRecordV1KeyProblems` walks the result against the exact key sets below, so a key added
 * anywhere without being listed here fails. Nothing here names a person, the reader's organisation, the
 * workspace's own name for what is shared, a source, a label, an environment, a key id or an entity id. Days
 * are `YYYY-MM-DD`; `committedAt` is to the second only on a link that shows times of day (D-43). "Shows time of
 * day" governs an entry's `occurredAt` (E-12); commit times are public on the chain by design, so nothing here
 * claims they are hidden.
 */

import type { AnswerItemV1, RequestItemV1, RequestSampleV1 } from './reader-link-v1';

export const SHARED_RECORD_SCHEMA_V1 = 'shared-record/v1' as const;

/** Members per page. */
export const SHARED_RECORD_PAGE_V1 = 50;
/** R7: at most this many of each list of the link's own activity, the newest, on the first page. */
export const SHARED_RECORD_ACTIVITY_MAX_V1 = 200;

export type SharedRecordClosedByV1 = 'code' | 'pacspace';

export interface SharedRecordMemberV1 {
  number: number;
  openedOn: string;
  closedOn: string;
  entries: number;
  closedBy: SharedRecordClosedByV1;
  lastSeq: number;
  joinedOn: string;
  joinedAfterLink: boolean;
  removed: { on: string; reason: string } | null;
  /** The trail rule's version the record joined under, as its join committed it on the index record (D-7). */
  ruleVersion: number;
  /** Present on a link that reveals anything: null until the lab's side reveals it (D-21). */
  revealed?: { on: string; later: boolean } | null;
  /** Present only when the record is not on record hash v2 (absent means v2). */
  recordHashVersion?: number;
  /** D-43: the commit time of the member's last entry; to the second only on a link that shows times of day. */
  committedAt?: string;
  /** D-44: present only on a link that shows what wrote it. */
  writtenBy?: { version: number; model: string; builtOn: string | null; runtime: string | null; guardrails: string | null } | null;
}

/** R7: a reader's request as the link commits it, with what the reader is told about where it stands. */
export interface SharedRecordRequestV1 {
  ref: string;
  status: 'committing' | 'waiting' | 'answered';
  items: RequestItemV1[];
  beyond: number;
  question: string | null;
  sample: RequestSampleV1 | null;
  dueOn: string | null;
  sentOn: string;
  answeredOn: string | null;
  /** The sent answer, once there is one. */
  answer: SharedRecordAnswerV1 | null;
}

/** R7: a sent answer's outcomes, declared fields, reasons and disclosure digests; never a disclosure or a reply. */
export interface SharedRecordAnswerV1 {
  items: AnswerItemV1[];
  /** "An agent at {organization}" when the lab's agent answered (D-22), null when a person did. */
  sentBy: string | null;
  sentOn: string;
}

/** R7: an acknowledgment whose entry is committed, by kind of sender only. */
export interface SharedRecordAcknowledgmentV1 {
  ref: string;
  check: string;
  sentOn: string;
  sentBy: 'person' | 'agent';
  flags: number;
}

/** R7: a device on the link, by its code, state, kind and day; never a name or a person. */
export interface SharedRecordDeviceV1 {
  deviceId: string;
  code: string;
  status: string;
  kind: string;
  addedOn: string;
}

export type SharedRecordRuleChangeKindV1 = 'rule' | 'scope';

export interface SharedRecordRuleV1 {
  committedOn: string;
  last: { on: string; what: SharedRecordRuleChangeKindV1 } | null;
  changes: Array<{ on: string; what: SharedRecordRuleChangeKindV1; reason: string }>;
}

export interface SharedRecordV1 {
  schema: typeof SHARED_RECORD_SCHEMA_V1;
  reference: string;
  organization: string;
  scope: string;
  /** Wordings the scope had after this link was made, newest last (`afterShare`). */
  previousScope: Array<{ scope: string; until: string }>;
  /**
   * The rule as a reader reads it (HANDOFF D10, "The rule changed." or "The rule was committed." with the reason):
   * the day it was committed, its latest change of any day by kind alone, and each change after this link was made
   * with the operator's reason, oldest first. Never the rule's sources or labels.
   */
  rule: SharedRecordRuleV1;
  sharedOn: string;
  link: {
    endsOn: string;
    extendedOn: string | null;
    opens: 'code' | 'email';
    people: number;
    allowance: { perMonth: number | null; changes: Array<{ on: string; from: number | null; to: number | null }> };
  };
  reveal: { mode: 'seals' | 'fields' | 'all'; fields: string[]; time: boolean };
  answers: { by: 'people' | 'agent'; fields: string[] };
  responseDays: number | null;
  joinsAfterLink: number;
  members: SharedRecordMemberV1[];
  /**
   * R7, on the first page only, each while its flag serves it: the link's own requests (each with its sent answer),
   * committed acknowledgments and devices, each the newest SHARED_RECORD_ACTIVITY_MAX_V1, oldest first. Members carry
   * their reveal state (`revealed`). The top-level `answers` stays the link's answer terms (R5).
   */
  requests?: SharedRecordRequestV1[];
  acknowledgments?: SharedRecordAcknowledgmentV1[];
  devices?: SharedRecordDeviceV1[];
  /** `activityComplete` is present with the lists: false when any of them holds only its newest items. */
  page: { after: number; next: number | null; activityComplete?: boolean };
}

type KeySet = { required: readonly string[]; optional?: readonly string[] };

/** The exact key sets, by path (`[]` marks a list's items). */
export const SHARED_RECORD_V1_KEYS: Readonly<Record<string, KeySet>> = {
  '': {
    required: ['schema', 'reference', 'organization', 'scope', 'previousScope', 'rule', 'sharedOn', 'link', 'reveal', 'answers', 'responseDays', 'joinsAfterLink', 'members', 'page'],
    optional: ['requests', 'acknowledgments', 'devices'],
  },
  'previousScope[]': { required: ['scope', 'until'] },
  rule: { required: ['committedOn', 'last', 'changes'] },
  'rule.last': { required: ['on', 'what'] },
  'rule.changes[]': { required: ['on', 'what', 'reason'] },
  link: { required: ['endsOn', 'extendedOn', 'opens', 'people', 'allowance'] },
  'link.allowance': { required: ['perMonth', 'changes'] },
  'link.allowance.changes[]': { required: ['on', 'from', 'to'] },
  reveal: { required: ['mode', 'fields', 'time'] },
  answers: { required: ['by', 'fields'] },
  'members[]': {
    required: ['number', 'openedOn', 'closedOn', 'entries', 'closedBy', 'lastSeq', 'joinedOn', 'joinedAfterLink', 'removed', 'ruleVersion'],
    optional: ['revealed', 'recordHashVersion', 'committedAt', 'writtenBy'],
  },
  'members[].removed': { required: ['on', 'reason'] },
  'members[].revealed': { required: ['on', 'later'] },
  'members[].writtenBy': { required: ['version', 'model', 'builtOn', 'runtime', 'guardrails'] },
  page: { required: ['after', 'next'], optional: ['activityComplete'] },
  'requests[]': { required: ['ref', 'status', 'items', 'beyond', 'question', 'sample', 'dueOn', 'sentOn', 'answeredOn', 'answer'] },
  'requests[].items[]': { required: ['number', 'seq', 'seal', 'picked'] },
  'requests[].sample': { required: ['method', 'seed', 'poolDigest', 'poolSize', 'leftOut', 'spread', 'removed'] },
  'requests[].sample.leftOut[]': { required: ['number', 'seq'] },
  'requests[].sample.removed[]': { required: ['number', 'seq'] },
  'requests[].answer': { required: ['items', 'sentBy', 'sentOn'] },
  'requests[].answer.items[]': { required: ['number', 'seq', 'outcome'], optional: ['declaredFields', 'disclosureDigest', 'reason'] },
  'requests[].answer.items[].reason': { required: ['kind'], optional: ['note'] },
  'acknowledgments[]': { required: ['ref', 'check', 'sentOn', 'sentBy', 'flags'] },
  'devices[]': { required: ['deviceId', 'code', 'status', 'kind', 'addedOn'] },
};

const isPlain = (v: unknown): v is Record<string, unknown> => typeof v === 'object' && v !== null && !Array.isArray(v);

/** Every key out of place in a payload, as `path.key`; empty when the payload holds exactly the allowed keys. */
export function sharedRecordV1KeyProblems(payload: unknown): string[] {
  const problems: string[] = [];
  const walk = (value: unknown, path: string) => {
    if (Array.isArray(value)) {
      for (const item of value) walk(item, `${path}[]`);
      return;
    }
    if (!isPlain(value)) return;
    const set = SHARED_RECORD_V1_KEYS[path];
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
export class SharedRecordShapeError extends Error {
  constructor(readonly problems: string[]) {
    super(`shared-record/v1 shape: ${problems.join('; ')}`);
  }
}

/** Builds the payload key by key and refuses any shape outside the allowlist. */
export function buildSharedRecordV1(input: Omit<SharedRecordV1, 'schema'>): SharedRecordV1 {
  const payload: SharedRecordV1 = {
    schema: SHARED_RECORD_SCHEMA_V1,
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
    link: {
      endsOn: input.link.endsOn,
      extendedOn: input.link.extendedOn,
      opens: input.link.opens,
      people: input.link.people,
      allowance: {
        perMonth: input.link.allowance.perMonth,
        changes: input.link.allowance.changes.map((c) => ({ on: c.on, from: c.from, to: c.to })),
      },
    },
    reveal: { mode: input.reveal.mode, fields: [...input.reveal.fields], time: input.reveal.time },
    answers: { by: input.answers.by, fields: [...input.answers.fields] },
    responseDays: input.responseDays,
    joinsAfterLink: input.joinsAfterLink,
    members: input.members.map(memberOf),
    page: { after: input.page.after, next: input.page.next },
  };
  if (input.requests !== undefined) payload.requests = input.requests.map(requestOf);
  if (input.acknowledgments !== undefined) {
    payload.acknowledgments = input.acknowledgments.map((a) => ({ ref: a.ref, check: a.check, sentOn: a.sentOn, sentBy: a.sentBy, flags: a.flags }));
  }
  if (input.devices !== undefined) {
    payload.devices = input.devices.map((d) => ({ deviceId: d.deviceId, code: d.code, status: d.status, kind: d.kind, addedOn: d.addedOn }));
  }
  if (input.page.activityComplete !== undefined) payload.page.activityComplete = input.page.activityComplete;
  const problems = sharedRecordV1KeyProblems(payload);
  if (problems.length) throw new SharedRecordShapeError(problems);
  return payload;
}

const pickOf = (p: { number: number; seq: number }) => ({ number: p.number, seq: p.seq });

function requestOf(r: SharedRecordRequestV1): SharedRecordRequestV1 {
  return {
    ref: r.ref,
    status: r.status,
    items: r.items.map((i) => ({ number: i.number, seq: i.seq, seal: i.seal, picked: i.picked })),
    beyond: r.beyond,
    question: r.question,
    sample: r.sample
      ? {
          method: r.sample.method,
          seed: r.sample.seed,
          poolDigest: r.sample.poolDigest,
          poolSize: r.sample.poolSize,
          leftOut: r.sample.leftOut.map(pickOf),
          spread: r.sample.spread,
          removed: r.sample.removed.map(pickOf),
        }
      : null,
    dueOn: r.dueOn,
    sentOn: r.sentOn,
    answeredOn: r.answeredOn,
    answer: r.answer ? { items: r.answer.items.map(answerItemOf), sentBy: r.answer.sentBy, sentOn: r.answer.sentOn } : null,
  };
}

function answerItemOf(i: AnswerItemV1): AnswerItemV1 {
  if (i.outcome === 'shown') return { number: i.number, seq: i.seq, outcome: 'shown', declaredFields: [...i.declaredFields], disclosureDigest: i.disclosureDigest };
  return { number: i.number, seq: i.seq, outcome: 'declined', reason: i.reason.kind === 'other' ? { kind: 'other', note: i.reason.note } : { kind: i.reason.kind } };
}

function memberOf(m: SharedRecordMemberV1): SharedRecordMemberV1 {
  const out: SharedRecordMemberV1 = {
    number: m.number,
    openedOn: m.openedOn,
    closedOn: m.closedOn,
    entries: m.entries,
    closedBy: m.closedBy,
    lastSeq: m.lastSeq,
    joinedOn: m.joinedOn,
    joinedAfterLink: m.joinedAfterLink,
    removed: m.removed ? { on: m.removed.on, reason: m.removed.reason } : null,
    ruleVersion: m.ruleVersion,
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

/** The link's state before opening, `GET /api/v1/s/:handle`: nothing else is served before a reader opens it. */
export interface SharedRecordLinkStateV1 {
  state: 'open' | 'ended' | 'off';
  organization: string;
  sharedOn: string;
  openMode: 'code' | 'email';
}
