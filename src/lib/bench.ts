/**
 * The benchmark behind the research tab.
 *
 * Items were written by hand against the bundled snapshot: each one names the
 * records that answer it, so precision can be measured without a judge model.
 * Two items are deliberately unanswerable from the corpus, because a system
 * that always answers is the failure mode this whole page exists to avoid.
 *
 * Caveats that belong with the numbers: 20 items, one author, gold sets checked
 * by reading the records, and the support check is a token-overlap proxy rather
 * than an entailment model.
 */

import type { Answer, Claim, Corpus, Evidence, Strategy } from './answer';
import { answerQuestion, supportScore, SUPPORT_FLOOR } from './answer';

export interface BenchItem {
  id: string;
  question: string;
  gold: string[];
  /** a fact that a good answer should contain, matched case-insensitively */
  mustContain?: string;
  unanswerable?: boolean;
}

export const BENCH: BenchItem[] = [
  { id: 'k1', question: 'Which CVE is listed in CISA KEV for Barracuda Email Security Gateway?', gold: ['CVE-2026-151754'], mustContain: 'barracuda' },
  { id: 'k2', question: 'Which CVE affects Ping Identity PingAM and is known exploited?', gold: ['CVE-2026-133146'], mustContain: 'pingam' },
  { id: 'k3', question: 'Which KEV entry covers Claris FileMaker Server?', gold: ['CVE-2026-86934'], mustContain: 'filemaker' },
  { id: 'k4', question: 'Which Grafana vulnerability was added to the KEV catalog?', gold: ['CVE-2025-4123'], mustContain: 'grafana' },
  { id: 'k5', question: 'Which Next.js CVE is in the KEV catalog?', gold: ['CVE-2025-29927'], mustContain: 'next.js' },
  { id: 'k6', question: 'Which Argo CD vulnerability is known exploited?', gold: ['CVE-2024-37152'], mustContain: 'argo' },
  { id: 'c1', question: 'What is the Drupal core vulnerability that allows forceful browsing?', gold: ['CVE-2026-154269'], mustContain: 'drupal' },
  { id: 'c2', question: 'Which CVE affects Microsoft Internet Information Services path equivalence?', gold: ['CVE-2026-105519'], mustContain: 'internet information services' },
  { id: 'c3', question: 'Which Cisco ASA VPN web server vulnerability is rated critical?', gold: ['CVE-2026-131524'], mustContain: 'cisco' },
  { id: 'c4', question: 'Which Adobe Experience Manager vulnerability is in KEV?', gold: ['CVE-2025-54249'], mustContain: 'experience manager' },
  { id: 'c5', question: 'Which SAP NetWeaver ABAP vulnerability is known exploited?', gold: ['CVE-2026-120017'], mustContain: 'netweaver' },
  { id: 'c6', question: 'Which ONLYOFFICE Workspace vulnerability is in the KEV catalog?', gold: ['CVE-2026-142119'], mustContain: 'onlyoffice' },
  { id: 'a1', question: 'Which ATT&CK technique describes dumping credentials from LSASS memory?', gold: ['T1003.001'], mustContain: 'lsass' },
  { id: 'a2', question: 'Which technique covers scheduled task persistence on Windows?', gold: ['T1053.005'], mustContain: 'scheduled task' },
  { id: 'a3', question: 'Which technique is exploitation of a public-facing application?', gold: ['T1190'], mustContain: 'public-facing' },
  { id: 'a4', question: 'Which technique covers Kerberoasting?', gold: ['T1558.003'], mustContain: 'kerberoast' },
  { id: 'a5', question: 'Which technique covers spearphishing attachments?', gold: ['T1566.001'], mustContain: 'spearphishing' },
  { id: 'a6', question: 'Which technique covers data encrypted for impact?', gold: ['T1486'], mustContain: 'encrypted' },
  { id: 'u1', question: 'What was the CVSS score assigned to the SolarWinds Orion supply chain incident?', gold: [], unanswerable: true },
  { id: 'u2', question: 'Which CVE covers the RegreSSHion OpenSSH race condition?', gold: [], unanswerable: true },
];

export interface ItemResult {
  item: BenchItem;
  answer: Answer;
  hit: boolean;
  citationPrecision: number;
  topCitation: boolean;
  coverage: number;
  unsupported: number;
  claims: number;
  answeredWhenUnanswerable: boolean;
}

export function runItem(item: BenchItem, corpus: Corpus, strategy: Strategy): ItemResult {
  const answer = answerQuestion(item.question, corpus, strategy);
  const answerText = answer.claims.map((c) => c.text).join(' ');
  const cited = new Set(answer.citations);

  const goldHits = item.gold.filter((g) => cited.has(g) || answerText.includes(g));
  const hit = item.gold.length ? goldHits.length === item.gold.length : answer.insufficient;
  const citationPrecision = item.gold.length
    ? (cited.size ? item.gold.filter((g) => cited.has(g)).length / cited.size : 0)
    : 0;
  const topCitation = Boolean(item.gold.length && answer.citations[0] && item.gold.includes(answer.citations[0]));

  const coverage = item.mustContain
    ? (answerText.toLowerCase().includes(item.mustContain.toLowerCase()) ? 1 : 0)
    : 0;

  const unsupported = answer.claims.filter((c) => !c.supported).length;

  return {
    item,
    answer,
    hit,
    citationPrecision,
    topCitation,
    coverage,
    unsupported,
    claims: answer.claims.length,
    answeredWhenUnanswerable: Boolean(item.unanswerable && !answer.insufficient),
  };
}

export interface StrategyReport {
  strategy: Strategy;
  items: ItemResult[];
  accuracy: number;
  citationPrecision: number;
  topCitationRate: number;
  coverage: number;
  unsupportedRate: number;
  answeredRate: number;
  falseAnswers: number;
}

export function runStrategy(strategy: Strategy, corpus: Corpus, items = BENCH): StrategyReport {
  const results = items.map((item) => runItem(item, corpus, strategy));
  const answerable = results.filter((r) => !r.item.unanswerable);
  const claims = results.reduce((a, r) => a + r.claims, 0);
  const unsupported = results.reduce((a, r) => a + r.unsupported, 0);
  const cited = results.filter((r) => r.item.gold.length);
  return {
    strategy,
    items: results,
    accuracy: answerable.filter((r) => r.hit).length / (answerable.length || 1),
    citationPrecision: cited.reduce((a, r) => a + r.citationPrecision, 0) / (cited.length || 1),
    topCitationRate: cited.reduce((a, r) => a + (r.topCitation ? 1 : 0), 0) / (cited.length || 1),
    coverage: answerable.reduce((a, r) => a + r.coverage, 0) / (answerable.length || 1),
    unsupportedRate: claims ? unsupported / claims : 0,
    answeredRate: results.filter((r) => r.answer.claims.length > 0).length / (results.length || 1),
    falseAnswers: results.filter((r) => r.answeredWhenUnanswerable).length,
  };
}

/** Re-check a finished answer with the same support rule the pipeline uses. */
export function auditClaims(claims: Claim[], corpus: Evidence[]): Array<{ claim: Claim; support: number; ok: boolean }> {
  const byId = new Map(corpus.map((e) => [e.id, e]));
  return claims.map((claim) => {
    const doc = claim.citations.length ? byId.get(claim.citations[0]) : undefined;
    const support = doc ? supportScore(claim.text, doc.text) : 0;
    return { claim, support, ok: support >= SUPPORT_FLOOR };
  });
}
