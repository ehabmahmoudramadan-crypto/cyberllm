/**
 * Extractive summarisation and timeline extraction.
 *
 * Sentences are scored by what they contain: identifiers, incident verbs,
 * figures, and where they sit in the report. The highest-scoring sentences are
 * returned in document order with the reason they were kept. No sentence is
 * rewritten, so nothing can drift from the source.
 */

import type { Entity } from './extract';
import { splitSentences } from './extract';

export interface SummaryLine {
  text: string;
  start: number;
  end: number;
  score: number;
  because: string[];
}

export interface TimelineEvent {
  when: string;
  text: string;
  start: number;
}

const INCIDENT_VERBS = [
  'exploited', 'exploiting', 'executed', 'deployed', 'dropped', 'exfiltrated', 'encrypted',
  'escalated', 'authenticated', 'downloaded', 'installed', 'beaconing', 'compromised',
  'affected', 'patched', 'disclosed', 'observed', 'detected', 'persisted', 'moved laterally',
  'accessed', 'harvested', 'phished', 'delivered', 'scanned', 'modified', 'disabled',
];

const ENTITY_WEIGHT: Record<string, number> = {
  cve: 3,
  technique: 2.2,
  ipv4: 1.8,
  domain: 1.8,
  hash: 1.8,
  product: 1.4,
  url: 1.2,
  port: 0.8,
  email: 0.8,
  cvss: 1.2,
};

export function summarise(text: string, entities: Entity[], keep = 5): { lines: SummaryLine[]; total: number } {
  const sentences = splitSentences(text);
  if (!sentences.length) return { lines: [], total: 0 };

  const scored = sentences.map((s, i) => {
    const because: string[] = [];
    let score = 0;

    const kinds = new Map<string, number>();
    for (const e of entities) {
      if (e.start >= s.start && e.end <= s.end) kinds.set(e.kind, (kinds.get(e.kind) ?? 0) + 1);
    }
    for (const [kind, n] of kinds) {
      score += (ENTITY_WEIGHT[kind] ?? 0.6) * Math.min(n, 3);
      because.push(`${n} ${kind}${n > 1 ? 's' : ''}`);
    }

    const lower = s.text.toLowerCase();
    const verbs = INCIDENT_VERBS.filter((v) => lower.includes(v));
    if (verbs.length) {
      score += Math.min(verbs.length, 3) * 1.1;
      because.push(`incident verb: ${verbs.slice(0, 3).join(', ')}`);
    }

    if (/\b\d{1,2}:\d{2}\b|\b(?:19|20)\d{2}-\d{2}-\d{2}\b/.test(s.text)) {
      score += 1.3;
      because.push('timestamp');
    }

    const words = s.text.split(/\s+/).length;
    if (words < 6) score -= 1.5;
    if (words > 55) score -= 1.2;
    if (i === 0) {
      score += 1.4;
      because.push('opening line');
    }
    if (i === 1) score += 0.4;

    return { ...s, score, because, i };
  });

  const chosen = [...scored]
    .sort((a, b) => b.score - a.score)
    .slice(0, Math.min(keep, scored.length))
    .sort((a, b) => a.i - b.i);

  return {
    lines: chosen.map(({ text: t, start, end, score, because }) => ({
      text: t,
      start,
      end,
      score: Math.round(score * 10) / 10,
      because,
    })),
    total: sentences.length,
  };
}

const DATE_PATTERNS: RegExp[] = [
  /\b(?:19|20)\d{2}-\d{2}-\d{2}(?:[T ]\d{2}:\d{2}(?::\d{2})?(?:Z|[+-]\d{2}:?\d{2})?)?\b/,
  /\b\d{1,2}:\d{2}(?::\d{2})?\s?(?:UTC|EET|EST|PST|GMT)?\b/,
  /\b\d{1,2}\s+(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+(?:19|20)\d{2}\b/i,
  /\b(?:Jan|Feb|Mar|Apr|May|Jun|Jul|Aug|Sep|Oct|Nov|Dec)[a-z]*\s+\d{1,2},?\s+(?:19|20)\d{2}\b/i,
];

export function extractTimeline(text: string): TimelineEvent[] {
  const events: TimelineEvent[] = [];
  for (const s of splitSentences(text)) {
    for (const re of DATE_PATTERNS) {
      const m = s.text.match(re);
      if (m) {
        events.push({ when: m[0].trim(), text: s.text, start: s.start });
        break;
      }
    }
  }
  return events.sort((a, b) => a.start - b.start);
}
