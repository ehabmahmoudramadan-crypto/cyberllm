/**
 * ATT&CK mapping.
 *
 * Two signals, both lexical and inspectable:
 *   1. technique names that appear verbatim in the text (e.g. "Phishing"),
 *   2. a hand-written indicator lexicon: tool names, commands and behaviours
 *      that analysts use as shorthand (lsass -> OS Credential Dumping).
 *
 * Each lexicon entry names the techniques it supports, so a mapping can always
 * show why it fired. There is no embedding model and no inference call.
 */

import type { AttackDataset, TechniqueRow } from '../data/load';

export interface AttackMatch {
  id: string;
  name: string;
  tactics: string[];
  score: number;
  reasons: string[];
}

interface Indicator {
  phrase: string;
  techniques: string[];
  weight: number;
}

/** Shorthand analysts actually write, mapped to enterprise technique ids. */
export const INDICATORS: Indicator[] = [
  { phrase: 'phishing attachment', techniques: ['T1566.001'], weight: 3 },
  { phrase: 'malicious attachment', techniques: ['T1566.001'], weight: 2 },
  { phrase: 'phishing link', techniques: ['T1566.002'], weight: 3 },
  { phrase: 'spearphishing', techniques: ['T1566'], weight: 2 },
  { phrase: 'phishing', techniques: ['T1566'], weight: 2 },
  { phrase: 'powershell', techniques: ['T1059.001'], weight: 3 },
  { phrase: 'command shell', techniques: ['T1059.003'], weight: 2 },
  { phrase: 'cmd.exe', techniques: ['T1059.003'], weight: 3 },
  { phrase: 'wmic', techniques: ['T1047'], weight: 3 },
  { phrase: 'windows management instrumentation', techniques: ['T1047'], weight: 3 },
  { phrase: 'scheduled task', techniques: ['T1053.005'], weight: 3 },
  { phrase: 'schtasks', techniques: ['T1053.005'], weight: 3 },
  { phrase: 'lsass', techniques: ['T1003.001'], weight: 3 },
  { phrase: 'mimikatz', techniques: ['T1003.001'], weight: 3 },
  { phrase: 'credential dumping', techniques: ['T1003'], weight: 3 },
  { phrase: 'ntds.dit', techniques: ['T1003.003'], weight: 3 },
  { phrase: 'dcsync', techniques: ['T1003.006'], weight: 3 },
  { phrase: 'kerberoasting', techniques: ['T1558.003'], weight: 3 },
  { phrase: 'pass the hash', techniques: ['T1550.002'], weight: 3 },
  { phrase: 'password spraying', techniques: ['T1110.003'], weight: 3 },
  { phrase: 'credential stuffing', techniques: ['T1110.004'], weight: 3 },
  { phrase: 'brute force', techniques: ['T1110'], weight: 2 },
  { phrase: 'ransomware', techniques: ['T1486'], weight: 3 },
  { phrase: 'file encryption', techniques: ['T1486'], weight: 2 },
  { phrase: 'shadow cop', techniques: ['T1490'], weight: 3 },
  { phrase: 'vssadmin', techniques: ['T1490'], weight: 3 },
  { phrase: 'exfiltrat', techniques: ['T1041'], weight: 2 },
  { phrase: 'command and control', techniques: ['T1071'], weight: 2 },
  { phrase: 'dns tunneling', techniques: ['T1071.004'], weight: 3 },
  { phrase: 'beacon', techniques: ['T1071'], weight: 1 },
  { phrase: 'remote desktop', techniques: ['T1021.001'], weight: 3 },
  { phrase: 'rdp', techniques: ['T1021.001'], weight: 2 },
  { phrase: 'admin share', techniques: ['T1021.002'], weight: 3 },
  { phrase: 'lateral movement', techniques: ['T1021'], weight: 2 },
  { phrase: 'webshell', techniques: ['T1505.003'], weight: 3 },
  { phrase: 'sql injection', techniques: ['T1190'], weight: 3 },
  { phrase: 'public-facing application', techniques: ['T1190'], weight: 2 },
  { phrase: 'valid account', techniques: ['T1078'], weight: 2 },
  { phrase: 'run key', techniques: ['T1547.001'], weight: 3 },
  { phrase: 'dll side-load', techniques: ['T1574.002'], weight: 3 },
  { phrase: 'process injection', techniques: ['T1055'], weight: 3 },
  { phrase: 'base64', techniques: ['T1027'], weight: 2 },
  { phrase: 'obfuscat', techniques: ['T1027'], weight: 2 },
  { phrase: 'certutil', techniques: ['T1140'], weight: 2 },
  { phrase: 'disable defender', techniques: ['T1562.001'], weight: 3 },
  { phrase: 'wevtutil', techniques: ['T1070.001'], weight: 3 },
  { phrase: 'clear windows event logs', techniques: ['T1070.001'], weight: 3 },
  { phrase: 'port scan', techniques: ['T1046'], weight: 3 },
  { phrase: 'network service scanning', techniques: ['T1046'], weight: 3 },
  { phrase: 'keylog', techniques: ['T1056.001'], weight: 3 },
  { phrase: 'screen capture', techniques: ['T1113'], weight: 2 },
  { phrase: 'remote monitoring', techniques: ['T1219'], weight: 2 },
  { phrase: 'supply chain', techniques: ['T1195'], weight: 2 },
  { phrase: 'drive-by', techniques: ['T1189'], weight: 2 },
  { phrase: 'usb', techniques: ['T1091'], weight: 1 },
  { phrase: 'stolen session', techniques: ['T1528'], weight: 2 },
  { phrase: 'create account', techniques: ['T1136'], weight: 2 },
  { phrase: 'archive collected data', techniques: ['T1560'], weight: 2 },
  { phrase: 'data from local system', techniques: ['T1005'], weight: 2 },
];

function namePhrases(t: TechniqueRow): string[] {
  const base = t.name.toLowerCase();
  const out = [base];
  const colon = base.indexOf(':');
  if (colon > 0) {
    const tail = base.slice(colon + 1).trim();
    if (tail.length > 5) out.push(tail);
  }
  return out;
}

export class AttackIndex {
  private byId = new Map<string, TechniqueRow>();
  private phrases: Array<{ phrase: string; id: string }> = [];
  readonly tactics: Array<{ short: string; id: string; name: string }>;

  constructor(readonly ds: AttackDataset) {
    for (const t of ds.techniques) this.byId.set(t[0], t);
    for (const t of ds.techniques) {
      for (const p of namePhrases(t)) this.phrases.push({ phrase: p, id: t[0] });
    }
    this.tactics = Object.entries(ds.tactics)
      .map(([short, [id, name]]) => ({ short, id, name }))
      .sort((a, b) => a.name.localeCompare(b.name));
  }

  get(id: string): TechniqueRow | undefined {
    return this.byId.get(id);
  }

  /** Techniques whose name appears in the text, plus lexicon hits. */
  match(text: string, limit = 12): AttackMatch[] {
    const lower = text.toLowerCase();
    const scores = new Map<string, { score: number; reasons: string[] }>();
    const bump = (id: string, score: number, reason: string) => {
      if (!this.byId.has(id)) return;
      const cur = scores.get(id) ?? { score: 0, reasons: [] };
      cur.score += score;
      if (!cur.reasons.includes(reason)) cur.reasons.push(reason);
      scores.set(id, cur);
    };

    for (const { phrase, id } of this.phrases) {
      if (lower.includes(phrase)) bump(id, 2.5, `name in text: "${phrase}"`);
    }
    for (const ind of INDICATORS) {
      const at = lower.indexOf(ind.phrase);
      if (at < 0) continue;
      const quoted = lower.slice(Math.max(0, at - 12), Math.min(lower.length, at + ind.phrase.length + 12)).trim();
      for (const id of ind.techniques) bump(id, ind.weight, `indicator "${ind.phrase}" in "…${quoted}…"`);
    }

    const out: AttackMatch[] = [];
    for (const [id, { score, reasons }] of scores) {
      const t = this.byId.get(id)!;
      out.push({ id, name: t[1], tactics: t[2], score, reasons });
    }
    return out.sort((a, b) => b.score - a.score || a.id.localeCompare(b.id)).slice(0, limit);
  }

  /** Parent techniques grouped by tactic, for the matrix view. */
  byTactic(): Map<string, TechniqueRow[]> {
    const map = new Map<string, TechniqueRow[]>();
    for (const t of this.ds.techniques) {
      if (t[0].includes('.')) continue;
      for (const tac of t[2]) {
        const list = map.get(tac) ?? [];
        list.push(t);
        map.set(tac, list);
      }
    }
    for (const list of map.values()) list.sort((a, b) => a[1].localeCompare(b[1]));
    return map;
  }
}
