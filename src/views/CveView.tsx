import { useDeferredValue, useMemo, useState } from 'react';
import type { Datasets } from '../App';
import { Empty, Panel, Severity, Stat } from '../components/ui';
import { cveIndex, fmtDate } from '../data/load';
import type { CveRow } from '../data/load';
import { searchCves } from '../lib/cve';
import { AttackIndex } from '../lib/attack';
import { extractEntities } from '../lib/extract';

export default function CveView(props: { data: Datasets; report: string }) {
  const { data } = props;
  const [q, setQ] = useState('');
  const query = useDeferredValue(q);
  const [sev, setSev] = useState('any');
  const [minScore, setMinScore] = useState(0);
  const [kevOnly, setKevOnly] = useState(false);
  const [year, setYear] = useState('any');
  const [selected, setSelected] = useState<string | null>(null);

  const years = useMemo(() => {
    const set = new Set(data.cves.rows.map((r) => r[1].slice(0, 4)));
    return [...set].sort().reverse();
  }, [data.cves]);

  const inReport = useMemo(() => {
    const ids = extractEntities(props.report, new Map()).filter((e) => e.kind === 'cve').map((e) => e.value);
    return new Set(ids);
  }, [props.report]);

  const results = useMemo(
    () => searchCves(data.cves, { query, severity: sev, minScore, kevOnly, year, limit: 120 }),
    [data.cves, query, sev, minScore, kevOnly, year],
  );

  const index = useMemo(() => cveIndex(data.cves), [data.cves]);
  const activeId = selected ?? results[0]?.row[0] ?? null;
  const attack = useMemo(() => new AttackIndex(data.attack), [data.attack]);
  const row: CveRow | undefined = activeId ? index.get(activeId) : undefined;
  const mapped = useMemo(() => (row ? attack.match(`${row[5]} ${row[6].join(' ')}`, 5) : []), [row, attack]);

  const critCount = results.filter((r) => r.row[3] === 'CRITICAL').length;
  const kevCount = results.filter((r) => r.row[9] === 1).length;

  return (
    <>
      <div className="page-head">
        <div className="eyebrow">
          <span>02 · CVE lookup</span>
          <span className="rule" />
          <span>NVD snapshot · {fmtDate(data.cves.feedTimestamp.slice(0, 10))}</span>
        </div>
        <h1>{data.cves.count.toLocaleString()} recent CVEs, ranked by what you asked.</h1>
        <p className="lede">
          BM25 over the description, exact filters on severity, score, year and known exploitation. Product names come
          from the CPE data in each record, which is also what the desk uses to spot products in a report.
        </p>
      </div>

      <div className="grid-3" style={{ marginBottom: 18 }}>
        <Stat label="Matches" value={results.length} unit={results.length === 120 ? 'shown' : ''} foot="capped at 120 rows" />
        <Stat label="Critical in matches" value={critCount} foot="CVSS 9.0 and above" />
        <Stat label="Known exploited" value={kevCount} foot="also listed in CISA KEV" />
      </div>

      <Panel title="Search" hint="space-separated terms are combined with OR, ranked by BM25">
        <div className="filters">
          <label className="field w-search">
            <span>Query</span>
            <input
              type="search"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="e.g. deserialization, exchange, path traversal, CVE-2026-131524"
            />
          </label>
          <label className="field w-narrow">
            <span>Severity</span>
            <select value={sev} onChange={(e) => setSev(e.target.value)}>
              {['any', 'CRITICAL', 'HIGH', 'MEDIUM', 'LOW', 'UNSCORED'].map((s) => (
                <option key={s} value={s}>
                  {s.toLowerCase()}
                </option>
              ))}
            </select>
          </label>
          <label className="field w-narrow">
            <span>Min CVSS</span>
            <select value={minScore} onChange={(e) => setMinScore(Number(e.target.value))}>
              {[0, 4, 7, 9].map((n) => (
                <option key={n} value={n}>
                  {n === 0 ? 'any' : `${n}.0+`}
                </option>
              ))}
            </select>
          </label>
          <label className="field w-narrow">
            <span>Published</span>
            <select value={year} onChange={(e) => setYear(e.target.value)}>
              <option value="any">any year</option>
              {years.map((y) => (
                <option key={y} value={y}>
                  {y}
                </option>
              ))}
            </select>
          </label>
          <label className="field" style={{ display: 'flex', gap: 8, alignItems: 'center', paddingBottom: 8 }}>
            <input
              type="checkbox"
              checked={kevOnly}
              onChange={(e) => setKevOnly(e.target.checked)}
              style={{ width: 16, height: 16 }}
            />
            <span style={{ margin: 0 }}>known exploited only</span>
          </label>
        </div>
      </Panel>

      <div className="desk" style={{ gridTemplateColumns: 'minmax(0, 1.4fr) minmax(0, 1fr)' }}>
        <section>
          <div className="col-head">
            <span>Results</span>
            <span className="right">click a row for the record</span>
          </div>
          <div style={{ maxHeight: 560, overflow: 'auto' }}>
            {results.length === 0 ? (
              <Empty title="Nothing matches those filters">
                Loosen the query, drop the minimum score, or clear the known-exploited filter. The snapshot only covers
                the recent feed, so older CVEs are not here.
              </Empty>
            ) : (
              <table className="data">
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>Severity</th>
                    <th>Published</th>
                    <th>Product / summary</th>
                  </tr>
                </thead>
                <tbody>
                  {results.map(({ row: r }) => (
                    <tr
                      key={r[0]}
                      className="row"
                      aria-selected={activeId === r[0]}
                      tabIndex={0}
                      onClick={() => setSelected(r[0])}
                      onKeyDown={(ev) => {
                        if (ev.key === 'Enter' || ev.key === ' ') {
                          ev.preventDefault();
                          setSelected(r[0]);
                        }
                      }}
                    >
                      <td className="id">
                        {r[0]}
                        {inReport.has(r[0]) ? <span className="chip signal" style={{ marginLeft: 6 }}>report</span> : null}
                        {r[9] === 1 ? <span className="chip" style={{ marginLeft: 6 }}>KEV</span> : null}
                      </td>
                      <td>
                        <Severity value={r[3]} score={r[2]} />
                      </td>
                      <td className="small muted" style={{ whiteSpace: 'nowrap' }}>
                        {r[1]}
                      </td>
                      <td className="small">
                        {r[7][0] ?? <span className="muted">{r[5].slice(0, 90)}{r[5].length > 90 ? '…' : ''}</span>}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
          </div>
        </section>

        <section>
          <div className="col-head">
            <span>Record</span>
            <span className="right">{row ? row[0] : 'no match'}</span>
          </div>
          <div style={{ padding: 16, maxHeight: 560, overflow: 'auto' }}>
            {!row ? (
              <Empty title="Pick a row">
                The record shows the full description, the CVSS vector, the CWE, the reference links and any ATT&amp;CK
                behaviour the description mentions.
              </Empty>
            ) : (
              <>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
                  <span className="chip mono dark">{row[0]}</span>
                  <Severity value={row[3]} score={row[2]} />
                  {row[9] === 1 ? <span className="chip signal">known exploited</span> : null}
                </div>
                <p style={{ marginTop: 0, fontSize: 13.5, lineHeight: 1.6 }}>{row[5]}</p>
                <dl className="kv">
                  <dt>Published</dt>
                  <dd>{fmtDate(row[1])}</dd>
                  <dt>CVSS vector</dt>
                  <dd className="mono small">{row[4] ?? 'not scored'}</dd>
                  <dt>Weakness</dt>
                  <dd>{row[6].join(', ') || 'not assigned'}</dd>
                  <dt>Products</dt>
                  <dd>{row[7].join(', ') || 'not listed in CPE data'}</dd>
                </dl>
                <div className="divider" />
                <div className="small muted" style={{ marginBottom: 6 }}>
                  References
                </div>
                {row[8].length ? (
                  row[8].map((u) => (
                    <div key={u} className="small" style={{ wordBreak: 'break-all', marginBottom: 4 }}>
                      <a href={u} target="_blank" rel="noreferrer noopener">
                        {u}
                      </a>
                    </div>
                  ))
                ) : (
                  <div className="small muted">none in the snapshot</div>
                )}
                <div className="divider" />
                <div className="small muted" style={{ marginBottom: 6 }}>
                  ATT&amp;CK behaviour the description mentions
                </div>
                {mapped.length ? (
                  mapped.map((m) => (
                    <div key={m.id} style={{ marginBottom: 6 }}>
                      <span className="chip mono">{m.id}</span> <span className="small">{m.name}</span>
                    </div>
                  ))
                ) : (
                  <div className="small muted">none recognised — the description is about a defect, not a behaviour.</div>
                )}
              </>
            )}
          </div>
        </section>
      </div>
    </>
  );
}
