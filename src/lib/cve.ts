/**
 * CVE retrieval over the bundled NVD snapshot.
 *
 * Ranking is BM25 over the description plus exact-id and product boosts. It is
 * a classic lexical ranker: no embeddings, no reranker, no model. Product,
 * severity, year and KEV filters are exact.
 */

import type { CveDataset, CveRow, KevRow } from '../data/load';

const STOP = new Set(
  'a an and are as at be been by for from has have in into is it its of on or that the this to via was were which with without all any can may not use used using allows allow attacker attackers vulnerability vulnerable versions version before after through'.split(
    ' ',
  ),
);

export function tokenize(s: string): string[] {
  return s
    .toLowerCase()
    .split(/[^a-z0-9.+-]+/)
    .map((t) => t.replace(/^[.-]+|[.-]+$/g, ''))
    .filter((t) => t.length > 1 && !STOP.has(t));
}

export interface SearchOptions {
  query?: string;
  severity?: string;
  kevOnly?: boolean;
  minScore?: number;
  year?: string;
  limit?: number;
}

export interface ScoredCve {
  row: CveRow;
  score: number;
  why: string;
}

export function searchCves(ds: CveDataset, opts: SearchOptions): ScoredCve[] {
  const q = (opts.query ?? '').trim();
  const terms = tokenize(q);
  const limit = opts.limit ?? 200;

  const filtered: CveRow[] = [];
  for (const row of ds.rows) {
    if (opts.kevOnly && row[9] !== 1) continue;
    if (opts.severity && opts.severity !== 'any' && (row[3] ?? 'UNSCORED') !== opts.severity) continue;
    if (opts.minScore != null && (row[2] ?? 0) < opts.minScore) continue;
    if (opts.year && opts.year !== 'any' && !row[1].startsWith(opts.year)) continue;
    filtered.push(row);
  }

  if (!terms.length) {
    return filtered.slice(0, limit).map((row) => ({ row, score: 0, why: 'newest first' }));
  }

  const df = new Map<string, number>();
  const docs = filtered.map((row) => {
    const text = `${row[0]} ${row[5]} ${row[6].join(' ')} ${row[7].join(' ')}`.toLowerCase();
    const tf = new Map<string, number>();
    for (const t of tokenize(text)) tf.set(t, (tf.get(t) ?? 0) + 1);
    for (const t of terms) if (tf.has(t)) df.set(t, (df.get(t) ?? 0) + 1);
    return { row, tf, len: [...tf.values()].reduce((a, b) => a + b, 0) || 1 };
  });

  const N = docs.length || 1;
  const avg = docs.reduce((a, d) => a + d.len, 0) / N;
  const k1 = 1.4;
  const b = 0.72;
  const out: ScoredCve[] = [];

  for (const d of docs) {
    let score = 0;
    const hits: string[] = [];
    for (const t of terms) {
      const f = d.tf.get(t) ?? 0;
      if (!f) continue;
      const idf = Math.log(1 + (N - (df.get(t) ?? 0) + 0.5) / ((df.get(t) ?? 0) + 0.5));
      score += idf * ((f * (k1 + 1)) / (f + k1 * (1 - b + (b * d.len) / avg)));
      hits.push(t);
    }
    if (d.row[0].toLowerCase() === q.toLowerCase()) {
      score += 50;
      hits.unshift('exact id');
    }
    if (d.row[9] === 1) score *= 1.06;
    if (score > 0) out.push({ row: d.row, score, why: hits.slice(0, 5).join(', ') });
  }

  return out.sort((x, y) => y.score - x.score || y.row[1].localeCompare(x.row[1])).slice(0, limit);
}

/** Lowercased product name -> display label, for entity extraction and filters. */
export function productIndex(ds: CveDataset): Map<string, string> {
  const map = new Map<string, string>();
  for (const row of ds.rows) {
    for (const p of row[7]) {
      const key = p.toLowerCase();
      if (key.length >= 4 && !map.has(key)) map.set(key, p);
    }
  }
  return map;
}

export function cvesForProduct(ds: CveDataset, product: string, limit = 12): CveRow[] {
  const key = product.toLowerCase();
  return ds.rows.filter((r) => r[7].some((p) => p.toLowerCase() === key)).slice(0, limit);
}

export function kevFor(kevRows: KevRow[], ids: string[]): Map<string, KevRow> {
  const want = new Set(ids);
  const out = new Map<string, KevRow>();
  for (const row of kevRows) if (want.has(row[0])) out.set(row[0], row);
  return out;
}
