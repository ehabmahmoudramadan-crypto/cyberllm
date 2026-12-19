/**
 * Entity extraction.
 *
 * Everything here is a pattern or a lookup over data that ships with the page.
 * There is no model: a CVE id is found because it matches the CVE id grammar,
 * a product is found because it appears in the product index built from the
 * bundled NVD snapshot, and so on. That is why every finding can point at the
 * exact character span it came from.
 */

export type EntityKind =
  | 'cve'
  | 'technique'
  | 'ipv4'
  | 'domain'
  | 'url'
  | 'hash'
  | 'email'
  | 'port'
  | 'product'
  | 'cvss';

export interface Entity {
  kind: EntityKind;
  value: string;
  start: number;
  end: number;
  /** where the value was recognised from, shown in the UI */
  via: string;
}

const RE = {
  cve: /\bCVE-\d{4}-\d{4,7}\b/gi,
  technique: /\bT\d{4}(?:\.\d{3})?\b/g,
  ipv4: /\b(?:(?:25[0-5]|2[0-4]\d|1?\d?\d)\.){3}(?:25[0-5]|2[0-4]\d|1?\d?\d)\b/g,
  url: /\bhttps?:\/\/[^\s<>"')\]]+/gi,
  email: /\b[\w.+-]+@[\w-]+\.[\w.-]{2,}\b/g,
  hash: /\b(?:[a-f0-9]{64}|[a-f0-9]{40}|[a-f0-9]{32})\b/gi,
  domain: /\b(?:[a-z0-9](?:[a-z0-9-]{0,61}[a-z0-9])?\.)+(?:com|net|org|io|co|ru|cn|info|biz|xyz|top|site|online|dev|app|gov|edu|mil|local|internal|cloud|tech|shop|me)\b/gi,
  port: /\bport\s+(\d{1,5})\b/gi,
  cvss: /\b(?:CVSS(?:v3(?:\.1)?)?|score)\D{0,12}(\d{1,2}(?:\.\d)?)\b/gi,
};

/** Domains that are noise in a security report (they are not attacker infrastructure). */
const DOMAIN_NOISE = new Set([
  'cve.org',
  'nvd.nist.gov',
  'attack.mitre.org',
  'cisa.gov',
  'mitre.org',
  'first.org',
  'w3.org',
  'example.com',
  'schema.org',
]);

function push(out: Entity[], kind: EntityKind, value: string, start: number, end: number, via: string) {
  out.push({ kind, value, start, end, via });
}

/**
 * @param text      the report
 * @param products  lowercased product name -> display label, from the CVE snapshot
 */
export function extractEntities(text: string, products: Map<string, string>): Entity[] {
  const out: Entity[] = [];

  for (const m of text.matchAll(RE.cve)) {
    push(out, 'cve', m[0].toUpperCase(), m.index!, m.index! + m[0].length, 'CVE id pattern');
  }
  for (const m of text.matchAll(RE.technique)) {
    push(out, 'technique', m[0].toUpperCase(), m.index!, m.index! + m[0].length, 'ATT&CK id pattern');
  }
  for (const m of text.matchAll(RE.url)) {
    push(out, 'url', m[0], m.index!, m.index! + m[0].length, 'URL pattern');
  }
  for (const m of text.matchAll(RE.email)) {
    push(out, 'email', m[0].toLowerCase(), m.index!, m.index! + m[0].length, 'email pattern');
  }
  for (const m of text.matchAll(RE.hash)) {
    const len = m[0].length;
    const kind = len === 64 ? 'sha256' : len === 40 ? 'sha1' : 'md5';
    push(out, 'hash', m[0].toLowerCase(), m.index!, m.index! + m[0].length, `${kind} pattern`);
  }
  for (const m of text.matchAll(RE.ipv4)) {
    push(out, 'ipv4', m[0], m.index!, m.index! + m[0].length, 'IPv4 pattern');
  }
  for (const m of text.matchAll(RE.domain)) {
    const value = m[0].toLowerCase();
    if (DOMAIN_NOISE.has(value)) continue;
    const insideUrl = out.some((e) => e.kind === 'url' && m.index! >= e.start && m.index! < e.end);
    if (insideUrl) continue;
    push(out, 'domain', value, m.index!, m.index! + m[0].length, 'domain pattern');
  }
  for (const m of text.matchAll(RE.port)) {
    push(out, 'port', m[1], m.index!, m.index! + m[0].length, 'port mention');
  }
  for (const m of text.matchAll(RE.cvss)) {
    const n = Number(m[1]);
    if (n >= 0 && n <= 10) {
      const at = m.index! + m[0].indexOf(m[1]);
      push(out, 'cvss', m[1], at, at + m[1].length, 'score mention');
    }
  }

  // products: matched against the index built from the CVE snapshot's CPE data
  const lower = text.toLowerCase();
  const taken: Array<[number, number]> = out.map((e) => [e.start, e.end]);
  for (const [needle, label] of products) {
    if (needle.length < 4) continue;
    let from = 0;
    for (;;) {
      const at = lower.indexOf(needle, from);
      if (at < 0) break;
      from = at + needle.length;
      const before = at === 0 ? ' ' : lower[at - 1];
      const after = at + needle.length >= lower.length ? ' ' : lower[at + needle.length];
      if (/[a-z0-9]/.test(before) || /[a-z0-9]/.test(after)) continue;
      if (taken.some(([s, e]) => at < e && at + needle.length > s)) continue;
      taken.push([at, at + needle.length]);
      push(out, 'product', label, at, at + needle.length, 'product index');
      break;
    }
  }

  return out.sort((a, b) => a.start - b.start);
}

export function groupByKind(entities: Entity[]): Map<EntityKind, string[]> {
  const map = new Map<EntityKind, string[]>();
  for (const e of entities) {
    const list = map.get(e.kind) ?? [];
    if (!list.includes(e.value)) list.push(e.value);
    map.set(e.kind, list);
  }
  return map;
}

export const KIND_LABEL: Record<EntityKind, string> = {
  cve: 'CVE',
  technique: 'ATT&CK',
  ipv4: 'IP address',
  domain: 'Domain',
  url: 'URL',
  hash: 'Hash',
  email: 'Email',
  port: 'Port',
  product: 'Product',
  cvss: 'Score',
};

/**
 * Sentence split that keeps offsets, so a summary can cite the original span.
 * Periods inside numbers (9.16.4, 2.1 GB) and inside domains do not end a
 * sentence, which is the bug that makes naive splitters mangle version strings.
 */
export function splitSentences(text: string): Array<{ text: string; start: number; end: number }> {
  const out: Array<{ text: string; start: number; end: number }> = [];
  let start = 0;

  const push = (end: number) => {
    const raw = text.slice(start, end);
    const trimmed = raw.trim();
    if (trimmed.length >= 2) {
      const lead = raw.length - raw.trimStart().length;
      out.push({ text: trimmed, start: start + lead, end: start + lead + trimmed.length });
    }
  };

  for (let i = 0; i < text.length; i += 1) {
    const ch = text[i];
    if (ch === '\n') {
      push(i);
      start = i + 1;
      continue;
    }
    if (ch === '.' || ch === '!' || ch === '?') {
      const prev = text[i - 1] ?? '';
      const next = text[i + 1] ?? '';
      // 9.16.4 and 2.1 are numbers, not sentence ends
      if (ch === '.' && /\d/.test(prev) && /\d/.test(next)) continue;
      // a domain or file extension: letter.letter with no space
      if (ch === '.' && /[a-z0-9]/i.test(prev) && /[a-z0-9]/i.test(next)) continue;
      let j = i + 1;
      while (j < text.length && (text[j] === '.' || text[j] === '!' || text[j] === '?')) j += 1;
      if (j < text.length && !/\s/.test(text[j])) continue;
      push(j);
      start = j;
      i = j - 1;
    }
  }
  push(text.length);
  return out;
}
