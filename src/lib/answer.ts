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

function contentTokens(s: string): string[] {
  return tokenize(s).filter((t) => !STOP.has(t));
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

function scoreDocs(query: string, docs: Evidence[]): Array<{ doc: Evidence; score: number }> {
  const terms = contentTokens(query);
  if (!terms.length) return [];
  const df = new Map<string, number>();
  const prepared = docs.map((doc) => {
    const tf = new Map<string, number>();
    const toks = contentTokens(`${doc.title} ${doc.text}`);
    for (const t of toks) tf.set(t, (tf.get(t) ?? 0) + 1);
    for (const t of terms) if (tf.has(t)) df.set(t, (df.get(t) ?? 0) + 1);
    return { doc, tf, len: toks.length || 1 };
  });
  const N = prepared.length || 1;
  const avg = prepared.reduce((a, p) => a + p.len, 0) / N;
  const k1 = 1.3;
  const b = 0.7;
  const out: Array<{ doc: Evidence; score: number }> = [];
  for (const p of prepared) {
    let score = 0;
    for (const t of terms) {
      const f = p.tf.get(t) ?? 0;
      if (!f) continue;
      const idf = Math.log(1 + (N - (df.get(t) ?? 0) + 0.5) / ((df.get(t) ?? 0) + 0.5));
      score += idf * ((f * (k1 + 1)) / (f + k1 * (1 - b + (b * p.len) / avg)));
    }
    if (score > 0) out.push({ doc: p.doc, score });
  }
  return out.sort((x, y) => y.score - x.score);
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

export function answerQuestion(question: string, corpus: Evidence[], strategy: Strategy): Answer {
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

  const ranked = scoreDocs(question, corpus);
  const top = ranked.slice(0, 4);
  const sufficient = top.length > 0 && top[0].score >= RETRIEVAL_FLOOR;

  if (!sufficient) {
    return {
      strategy,
      claims: [],
      citations: [],
      insufficient: true,
      note: top.length
        ? `Best passage scored ${top[0].score.toFixed(2)} against a floor of ${RETRIEVAL_FLOOR}.`
        : 'No passage in the corpus shares a content word with the question.',
    };
  }

  let claims: Claim[] = top.map(({ doc }) => {
    const text = claimFrom(doc);
    return { text, citations: [doc.id], supported: false, support: supportScore(text, doc.text) };
  });
  claims = claims.map((c) => ({ ...c, supported: c.support >= SUPPORT_FLOOR }));

  if (strategy === 'retrieval') {
    claims = claims.map((c) => ({ ...c, citations: [] }));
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
