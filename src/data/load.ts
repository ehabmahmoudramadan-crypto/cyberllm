/**
 * Dataset loaders.
 *
 * Every dataset here is a real, dated snapshot of a public source, built by
 * `scripts/build-data.py` and shipped as static JSON next to the app. Nothing
 * in this file calls a model or a server.
 */

export type CveRow = [
  id: string,
  published: string,
  score: number | null,
  severity: string | null,
  vector: string | null,
  description: string,
  cwes: string[],
  products: string[],
  references: string[],
  kev: 0 | 1,
];

export type KevRow = [
  cveID: string,
  vendor: string,
  product: string,
  name: string,
  dateAdded: string,
  shortDescription: string,
  requiredAction: string,
  ransomware: string,
  dueDate: string,
];

export type TechniqueRow = [
  id: string,
  name: string,
  tactics: string[],
  platforms: string[],
  description: string,
  detection: string,
  mitigationCount: number,
];

export interface CveDataset {
  source: string;
  feedTimestamp: string;
  count: number;
  rows: CveRow[];
}

export interface KevDataset {
  source: string;
  catalogVersion: string;
  dateReleased: string;
  count: number;
  rows: KevRow[];
}

export interface AttackDataset {
  source: string;
  attackVersion: string;
  count: number;
  tactics: Record<string, [string, string, string]>;
  techniques: TechniqueRow[];
}

const base = import.meta.env.BASE_URL;

async function getJson<T>(file: string): Promise<T> {
  const res = await fetch(`${base}data/${file}`, { cache: 'force-cache' });
  if (!res.ok) throw new Error(`${file} could not be loaded (HTTP ${res.status})`);
  return (await res.json()) as T;
}

let cves: Promise<CveDataset> | null = null;
let kev: Promise<KevDataset> | null = null;
let attack: Promise<AttackDataset> | null = null;

export function loadCves(): Promise<CveDataset> {
  cves ??= getJson<CveDataset>('cves.json');
  return cves;
}

export function loadKev(): Promise<KevDataset> {
  kev ??= getJson<KevDataset>('kev.json');
  return kev;
}

export function loadAttack(): Promise<AttackDataset> {
  attack ??= getJson<AttackDataset>('attack.json');
  return attack;
}

/** CVE records keyed by id, built once per page load. */
const idIndexes = new WeakMap<CveDataset, Map<string, CveRow>>();

export function cveIndex(ds: CveDataset): Map<string, CveRow> {
  let map = idIndexes.get(ds);
  if (!map) {
    map = new Map(ds.rows.map((r) => [r[0], r]));
    idIndexes.set(ds, map);
  }
  return map;
}

export function severityOf(row: CveRow): string {
  return row[3] ?? 'UNSCORED';
}

export function fmtDate(iso: string): string {
  if (!iso) return '—';
  const d = new Date(iso);
  if (Number.isNaN(d.getTime())) return iso;
  return d.toLocaleDateString('en-GB', { day: '2-digit', month: 'short', year: 'numeric' });
}
