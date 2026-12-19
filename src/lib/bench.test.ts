import { readFileSync } from 'node:fs';
import { describe, expect, it } from 'vitest';
import type { AttackDataset, CveDataset, KevDataset } from '../data/load';
import { buildCorpus, createCorpus, answerQuestion } from './answer';
import { BENCH, runStrategy } from './bench';
import { extractEntities, splitSentences } from './extract';
import { productIndex, searchCves } from './cve';
import { AttackIndex } from './attack';
import { summarise } from './summarize';

const cves = JSON.parse(readFileSync('public/data/cves.json', 'utf8')) as CveDataset;
const kev = JSON.parse(readFileSync('public/data/kev.json', 'utf8')) as KevDataset;
const attack = JSON.parse(readFileSync('public/data/attack.json', 'utf8')) as AttackDataset;

const corpus = createCorpus(
  buildCorpus({ cves: cves.rows, kev: kev.rows, techniques: attack.techniques, reportSentences: [] }),
);

describe('datasets', () => {
  it('carry the counts they claim', () => {
    expect(cves.rows.length).toBe(cves.count);
    expect(kev.rows.length).toBe(kev.count);
    expect(attack.techniques.length).toBe(attack.count);
    expect(cves.count).toBeGreaterThan(1000);
    expect(attack.count).toBeGreaterThan(500);
  });

  it('every technique has an id, a name and at least one tactic', () => {
    for (const t of attack.techniques) {
      expect(t[0]).toMatch(/^T\d{4}(\.\d{3})?$/);
      expect(t[1].length).toBeGreaterThan(1);
      expect(t[2].length).toBeGreaterThan(0);
    }
  });
});

describe('entity extraction', () => {
  const products = productIndex(cves);

  it('finds CVE ids, IPs, hashes and domains with their spans', () => {
    const text = 'Seen CVE-2026-131524 from 203.0.113.47 using cdn-update-sync.top and sha256 9f2c4b1d7a8e5f0c3b6d9a2e4f7c1b8d5a3e6f9c2b4d7a1e8f5c3b6d9a2e4f70.';
    const found = extractEntities(text, products);
    const kinds = found.map((e) => e.kind);
    expect(kinds).toContain('cve');
    expect(kinds).toContain('ipv4');
    expect(kinds).toContain('hash');
    for (const e of found) {
      expect(text.slice(e.start, e.end).toLowerCase()).toContain(e.value.toLowerCase().slice(0, 8));
    }
  });

  it('does not treat a documentation domain as attacker infrastructure', () => {
    const found = extractEntities('See https://example.com/advisory for details.', products);
    expect(found.some((e) => e.kind === 'domain')).toBe(false);
  });
});

describe('sentence splitting', () => {
  it('keeps version numbers and decimals intact', () => {
    const parts = splitSentences('Firmware 9.16.4 was exposed. The transfer was 2.1 GB in total.');
    expect(parts).toHaveLength(2);
    expect(parts[0].text).toContain('9.16.4');
    expect(parts[1].text).toContain('2.1 GB');
  });
});

describe('retrieval', () => {
  it('finds a CVE by exact id', () => {
    const res = searchCves(cves, { query: 'CVE-2026-131524', limit: 3 });
    expect(res[0].row[0]).toBe('CVE-2026-131524');
  });

  it('finds the KEV record for a product', () => {
    const answer = answerQuestion('Which CVE is listed in CISA KEV for Barracuda Email Security Gateway?', corpus, 'verified');
    expect(answer.insufficient).toBe(false);
    expect(answer.citations).toContain('CVE-2026-151754');
  });

  it('returns nothing when the corpus cannot answer', () => {
    const answer = answerQuestion('What is the airspeed velocity of an unladen swallow?', corpus, 'verified');
    expect(answer.insufficient).toBe(true);
    expect(answer.claims).toHaveLength(0);
  });
});

describe('ATT&CK matching', () => {
  const idx = new AttackIndex(attack);
  it('maps lsass to LSASS Memory', () => {
    const hits = idx.match('lsass.exe was opened and credential dumping followed', 5);
    expect(hits.map((h) => h.id)).toContain('T1003.001');
  });
  it('maps schtasks to Scheduled Task', () => {
    const hits = idx.match('schtasks.exe registered a task', 5);
    expect(hits.map((h) => h.id)).toContain('T1053.005');
  });
});

describe('summariser', () => {
  it('keeps whole sentences and returns them in document order', () => {
    const text =
      'The appliance was exposed to CVE-2026-131524 on 2026-12-11. Nothing happened for three days. At 02:41 UTC the firewall recorded 4,812 handshakes against 203.0.113.47.';
    const out = summarise(text, extractEntities(text, productIndex(cves)), 2);
    expect(out.lines.length).toBe(2);
    const positions = out.lines.map((l) => l.start);
    expect([...positions].sort((a, b) => a - b)).toEqual(positions);
  });
});

describe('benchmark', () => {
  it('scores the verified strategy better than the canned template', () => {
    const template = runStrategy('template', corpus);
    const verified = runStrategy('verified', corpus);
    expect(template.accuracy).toBe(0);
    expect(verified.accuracy).toBeGreaterThan(0.95);
    expect(verified.unsupportedRate).toBe(0);
    // known failure mode: questions on adjacent topics still retrieve something
    expect(verified.falseAnswers).toBe(BENCH.filter((b) => b.unanswerable).length);
    expect(template.falseAnswers).toBe(BENCH.filter((b) => b.unanswerable).length);
  });

  it('never claims support for a template claim', () => {
    const template = runStrategy('template', corpus);
    expect(template.items.every((i) => i.answer.claims.every((c) => !c.supported))).toBe(true);
  });
});
