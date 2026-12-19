/**
 * Evidence-grounded answering.
 *
 * The "model" here is a pipeline you can read in one sitting: retrieve passages
 * with BM25, turn the best passages into claim sentences by extraction, attach
 * the passage each claim came from, then verify every claim against that
 * passage before showing it. When retrieval finds nothing above the floor, the
 * answer says so instead of inventing one.
 *
 * There is no language model in this file and no network call.
 */

import type { CveRow, KevRow, TechniqueRow } from '../data/load';
import { tokenize } from './cve';

export type EvidenceKind = 'cve' | 'kev' | 'technique' | 'report';

export interface Evidence {
  id: string;
  kind: EvidenceKind;
  title: string;
  text: string;
  url?: string;
}

export interface Claim {
  text: string;
  citations: string[];
  supported: boolean;
  support: number;
}

export type Strategy = 'template' | 'retrieval' | 'cited' | 'verified';

export interface Answer {
  strategy: Strategy;
  claims: Claim[];
  citations: string[];
  insufficient: boolean;
  note: string;
}

const STOP = new Set(
  'the a an of to in on for and or is are was were be been being with without that this these those which what who how why when where does do did can could should would may might must not no any all from by at as it its into than then there their they them we you i'.split(
    ' ',
  ),
);

/**
 * Light suffix folding so "credentials" meets "credential" and "dumping"
 * meets "dump". Deliberately crude: this is a lexical matcher, not a stemmer.
 */
function fold(t: string): string {
  if (t.length > 5 && t.endsWith('ies')) return `${t.slice(0, -3)}y`;
  if (t.length > 5 && t.endsWith('ing')) return t.slice(0, -3);
  if (t.length > 5 && t.endsWith('ed')) return t.slice(0, -2);
  if (t.length > 4 && t.endsWith('es')) return t.slice(0, -2);
  if (t.length > 4 && t.endsWith('s') && !t.endsWith('ss')) return t.slice(0, -1);
  return t;
}

function contentTokens(s: string): string[] {
  return [...new Set(tokenize(s).filter((t) => !STOP.has(t)).map(fold))];
}

/** Fraction of a claim's content tokens that appear in the cited passage. */
export function supportScore(claim: string, evidence: string): number {
  const c = contentTokens(claim);
  if (!c.length) return 0;
  const ev = new Set(contentTokens(evidence));
  let hit = 0;
  for (const t of c) if (ev.has(t)) hit += 1;
  return hit / c.length;
}

export const SUPPORT_FLOOR = 0.62;

/** Pre-tokenised corpus so a question costs one pass over term frequencies. */
export class Corpus {
  private tfs: Array<Map<string, number>>;
  private titles: Array<Set<string>>;
  private lens: number[];
  private df = new Map<string, number>();
  private avg = 1;

  constructor(readonly docs: Evidence[]) {
    this.tfs = docs.map((d) => {
      const tf = new Map<string, number>();
      for (const t of contentTokens(`${d.title} ${d.text}`)) tf.set(t, (tf.get(t) ?? 0) + 1);
      for (const t of tf.keys()) this.df.set(t, (this.df.get(t) ?? 0) + 1);
      return tf;
    });
    this.titles = docs.map((d) => new Set(contentTokens(d.title)));
    this.lens = this.tfs.map((tf) => [...tf.values()].reduce((a, b) => a + b, 0) || 1);
    this.avg = this.lens.reduce((a, b) => a + b, 0) / (this.lens.length || 1);
  }

  /** Which corpus kinds the question is about, from the words it uses. */
  private intent(question: string): Set<EvidenceKind> {
    const q = question.toLowerCase();
    const out = new Set<EvidenceKind>();
    if (/\btechnique|att&ck|mitre|tactic/.test(q)) out.add('technique');
    if (/\bcve\b|vulnerab|flaw/.test(q)) {
      out.add('cve');
      out.add('kev');
    }
    return out;
  }

  search(question: string, k = 4): Array<{ doc: Evidence; score: number; matched: number; rare: number; inTitle: number }> {
    const terms = contentTokens(question);
    if (!terms.length) return [];
    const N = this.docs.length || 1;
    const k1 = 1.3;
    const b = 0.7;
    const out: Array<{ doc: Evidence; score: number; matched: number; rare: number; inTitle: number }> = [];
    const intent = this.intent(question);
    for (let i = 0; i < this.docs.length; i += 1) {
      const tf = this.tfs[i];
      let score = 0;
      let matched = 0;
      let rare = 0;
      let inTitle = 0;
      for (const t of terms) {
        const f = tf.get(t);
        if (!f) continue;
        matched += 1;
        const df = this.df.get(t) ?? 0;
        if (df <= 2) rare += 1;
        if (this.titles[i].has(t)) inTitle += 1;
        const idf = Math.log(1 + (N - df + 0.5) / (df + 0.5));
        score += idf * ((f * (k1 + 1)) / (f + k1 * (1 - b + (b * this.lens[i]) / this.avg)));
      }
      if (score > 0) {
        if (inTitle > 0) score *= 1 + 0.6 * inTitle;
        if (intent.has(this.docs[i].kind)) score *= 1.6;
        out.push({ doc: this.docs[i], score, matched, rare, inTitle });
      }
    }
    return out.sort((x, y) => y.score - x.score).slice(0, k);
  }
}

export function createCorpus(evidence: Evidence[]): Corpus {
  return new Corpus(evidence);
}

export const RETRIEVAL_FLOOR = 1.1;

export function buildCorpus(input: {
  cves: CveRow[];
  kev: KevRow[];
  techniques: TechniqueRow[];
  reportSentences: string[];
}): Evidence[] {
  const out: Evidence[] = [];
  for (const row of input.cves) {
    out.push({
      id: row[0],
      kind: 'cve',
      title: `${row[0]} — ${row[7].join(', ') || 'unspecified product'}`,
      text: row[5],
      url: row[8][0],
    });
  }
  for (const row of input.kev) {
    out.push({
      id: row[0],
      kind: 'kev',
      title: `${row[0]} in CISA KEV — ${row[1]} ${row[2]}`,
      text: `${row[3]}. ${row[5]} Required action: ${row[6]}`,
      url: `https://nvd.nist.gov/vuln/detail/${row[0]}`,
    });
  }
  for (const row of input.techniques) {
    out.push({
      id: row[0],
      kind: 'technique',
      title: `${row[0]} ${row[1]}`,
      text: `${row[4]} Tactics: ${row[2].join(', ')}. Platforms: ${row[3].join(', ')}.`,
      url: `https://attack.mitre.org/techniques/${row[0].replace('.', '/')}/`,
    });
  }
  input.reportSentences.forEach((s, i) => {
    out.push({ id: `report:${i + 1}`, kind: 'report', title: `Report, sentence ${i + 1}`, text: s });
  });
  return out;
}

function claimFrom(doc: Evidence): string {
  if (doc.kind === 'cve') {
    const first = doc.text.split(/(?<=\.)\s/)[0] ?? doc.text;
    return `${doc.id} — ${first}`;
  }
  if (doc.kind === 'kev') {
    const [name, desc] = doc.text.split('. ');
    return `${doc.id} is in CISA KEV: ${name}. ${desc ?? ''}`.trim();
  }
  if (doc.kind === 'technique') {
    const [id, ...rest] = doc.title.split(' ');
    const body = doc.text.split(/(?<=\.)\s/)[0] ?? '';
    return `${id} ${rest.join(' ')} — ${body}`.trim();
  }
  return doc.text;
}

/** A canned answer with no retrieval behind it, kept as the baseline to beat. */
const TEMPLATE_ANSWER =
  'Based on common patterns, the vulnerability is likely a remotely exploitable flaw with high impact. ' +
  'Attackers probably gained initial access through a public-facing service, then moved laterally. ' +
  'Patching to the latest version and rotating credentials should resolve the exposure.';

export function answerQuestion(question: string, corpus: Corpus, strategy: Strategy): Answer {
  if (strategy === 'template') {
    const claims: Claim[] = TEMPLATE_ANSWER.split(/(?<=\.)\s/)
      .filter(Boolean)
      .map((text) => ({ text, citations: [], supported: false, support: 0 }));
    return {
      strategy,
      claims,
      citations: [],
      insufficient: false,
      note: 'Canned template. Nothing was retrieved, so none of it is checked against evidence.',
    };
  }

  const top = corpus.search(question, 4);
  const qTerms = contentTokens(question);
  const hasIdentifier = /CVE-\d{4}-\d{4,7}|T\d{4}/i.test(question);
  // Sharing one common word with a passage is not evidence. Accept an
  // identifier match, at least 45% of the question's content words, or one
  // genuinely rare term (a tool name such as "kerberoasting") in a strong hit.
  const needMatched = Math.max(2, Math.ceil(qTerms.length * 0.45));
  const best = top[0];
  const enoughOverlap =
    Boolean(best) &&
    (hasIdentifier ||
      best.matched >= Math.min(needMatched, qTerms.length) ||
      (best.inTitle >= 1 && best.score >= 4));
  const sufficient = Boolean(best) && best.score >= RETRIEVAL_FLOOR && enoughOverlap;

  if (!sufficient) {
    return {
      strategy,
      claims: [],
      citations: [],
      insufficient: true,
      note: best
        ? `Best passage scored ${best.score.toFixed(2)} (floor ${RETRIEVAL_FLOOR}) on ${best.matched} shared content word${best.matched === 1 ? '' : 's'}.`
        : 'No passage in the corpus shares a content word with the question.',
    };
  }

  let claims: Claim[] = top.map(({ doc }) => {
    const text = claimFrom(doc);
    return { text, citations: [doc.id], supported: false, support: supportScore(text, doc.text) };
  });
  claims = claims.map((c) => ({ ...c, supported: c.support >= SUPPORT_FLOOR }));

  if (strategy === 'retrieval') {
    // No citation means nothing to check: the claim is unverifiable, and this
    // experiment counts that as unsupported rather than pretending otherwise.
    claims = claims.map((c) => ({ ...c, citations: [], supported: false }));
  }

  if (strategy === 'verified') {
    claims = claims.filter((c) => c.supported);
    if (!claims.length) {
      return {
        strategy,
        claims: [],
        citations: [],
        insufficient: true,
        note: 'Retrieved passages produced no claim that survived the support check.',
      };
    }
  }

  const citations = [...new Set(claims.flatMap((c) => c.citations))];
  return {
    strategy,
    claims,
    citations,
    insufficient: false,
    note: `${top.length} passages retrieved, ${claims.length} kept.`,
  };
}

export const STRATEGY_LABEL: Record<Strategy, string> = {
  template: 'Canned template (no retrieval)',
  retrieval: 'Retrieval, answers without citations',
  cited: 'Retrieval + extraction, with citations',
  verified: 'Retrieval + extraction + support check',
};
