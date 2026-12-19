import { useDeferredValue, useMemo, useState } from 'react';
import type { Datasets } from '../App';
import { Empty, Panel, Stat } from '../components/ui';
import { fmtDate } from '../data/load';
import type { KevRow } from '../data/load';

export default function IntelView(props: { data: Datasets }) {
  const { data } = props;
  const [q, setQ] = useState('');
  const query = useDeferredValue(q.trim().toLowerCase());
  const [vendor, setVendor] = useState('any');
  const [ransomOnly, setRansomOnly] = useState(false);
  const [selected, setSelected] = useState<string | null>(null);

  const vendors = useMemo(() => {
    const counts = new Map<string, number>();
    for (const r of data.kev.rows) counts.set(r[1], (counts.get(r[1]) ?? 0) + 1);
    return [...counts.entries()].sort((a, b) => b[1] - a[1]);
  }, [data.kev]);

  const results = useMemo(() => {
    return data.kev.rows.filter((r) => {
      if (vendor !== 'any' && r[1] !== vendor) return false;
      if (ransomOnly && r[7] !== 'Known') return false;
      if (!query) return true;
      return `${r[0]} ${r[1]} ${r[2]} ${r[3]} ${r[5]}`.toLowerCase().includes(query);
    });
  }, [data.kev, query, vendor, ransomOnly]);

  const ransomware = useMemo(() => data.kev.rows.filter((r) => r[7] === 'Known').length, [data.kev]);
  const recent = useMemo(() => {
    const cutoff = new Date(data.kev.dateReleased);
    cutoff.setDate(cutoff.getDate() - 30);
    return data.kev.rows.filter((r) => new Date(r[4]) >= cutoff).length;
  }, [data.kev]);

  const activeId = selected ?? results[0]?.[0] ?? null;
  const row: KevRow | undefined = activeId ? data.kev.rows.find((r) => r[0] === activeId) : undefined;

  return (
    <>
      <div className="page-head">
        <div className="eyebrow">
          <span>04 · Exploited</span>
          <span className="rule" />
          <span>
            CISA KEV {data.kev.catalogVersion} · released {fmtDate(data.kev.dateReleased.slice(0, 10))}
          </span>
        </div>
        <h1>Which of these is being used in the wild, right now.</h1>
        <p className="lede">
          The Known Exploited Vulnerabilities catalog is the fastest way to turn a long CVE list into a short one. Each
          row here is CISA&rsquo;s statement that the flaw has been exploited, with the remediation deadline federal
          agencies were given and whether ransomware operators are known to use it.
        </p>
      </div>

      <div className="grid-3" style={{ marginBottom: 18 }}>
        <Stat label="Entries" value={data.kev.count} foot="the whole catalog in the snapshot" />
        <Stat label="Ransomware-linked" value={ransomware} foot="CISA flags known use by ransomware" />
        <Stat label="Added in 30 days" value={recent} foot={`before ${fmtDate(data.kev.dateReleased.slice(0, 10))}`} />
      </div>

      <Panel title="Search" hint="vendor, product, CVE id or words from the description">
        <div className="filters">
          <label className="field w-search">
            <span>Query</span>
            <input
              type="search"
              value={q}
              onChange={(e) => setQ(e.target.value)}
              placeholder="e.g. Ivanti, command injection, CVE-2025-29927"
            />
          </label>
          <label className="field w-narrow" style={{ flexBasis: 220 }}>
            <span>Vendor</span>
            <select value={vendor} onChange={(e) => setVendor(e.target.value)}>
              <option value="any">all vendors</option>
              {vendors.map(([v, n]) => (
                <option key={v} value={v}>
                  {v} ({n})
                </option>
              ))}
            </select>
          </label>
          <label className="field" style={{ display: 'flex', gap: 8, alignItems: 'center', paddingBottom: 8 }}>
            <input
              type="checkbox"
              checked={ransomOnly}
              onChange={(e) => setRansomOnly(e.target.checked)}
              style={{ width: 16, height: 16 }}
            />
            <span style={{ margin: 0 }}>ransomware-linked only</span>
          </label>
        </div>
      </Panel>

      <div className="desk" style={{ gridTemplateColumns: 'minmax(0, 1.3fr) minmax(0, 1fr)' }}>
        <section>
          <div className="col-head">
            <span>Catalog</span>
            <span className="right">{results.length.toLocaleString()} entries</span>
          </div>
          <div style={{ maxHeight: 560, overflow: 'auto' }}>
            {results.length === 0 ? (
              <Empty title="No entry matches">
                Try a vendor name, or clear the ransomware filter. The catalog only holds CVEs CISA has seen exploited.
              </Empty>
            ) : (
              <table className="data">
                <thead>
                  <tr>
                    <th>CVE</th>
                    <th>Vendor / product</th>
                    <th style={{ width: 110 }}>Added</th>
                  </tr>
                </thead>
                <tbody>
                  {results.slice(0, 200).map((r) => (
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
                        {r[7] === 'Known' ? <span className="chip signal" style={{ marginLeft: 6 }}>ransom</span> : null}
                      </td>
                      <td className="small">
                        {r[1]} — {r[2]}
                      </td>
                      <td className="small muted" style={{ whiteSpace: 'nowrap' }}>
                        {fmtDate(r[4])}
                      </td>
                    </tr>
                  ))}
                </tbody>
              </table>
            )}
            {results.length > 200 ? (
              <div className="small muted" style={{ padding: '10px 12px' }}>
                Showing the first 200 of {results.length.toLocaleString()}. Narrow the query to see the rest.
              </div>
            ) : null}
          </div>
        </section>

        <section>
          <div className="col-head">
            <span>Entry</span>
            <span className="right">{row ? row[0] : 'no match'}</span>
          </div>
          <div style={{ padding: 16, maxHeight: 560, overflow: 'auto' }}>
            {!row ? (
              <Empty title="Pick an entry">
                You get the vulnerability name, CISA&rsquo;s short description, the required action and the remediation
                due date.
              </Empty>
            ) : (
              <>
                <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
                  <span className="chip mono dark">{row[0]}</span>
                  {row[7] === 'Known' ? <span className="chip signal">ransomware use known</span> : null}
                </div>
                <div style={{ fontFamily: 'var(--display)', fontSize: 18, fontWeight: 600, marginBottom: 8 }}>
                  {row[3]}
                </div>
                <p style={{ marginTop: 0, fontSize: 13.5, lineHeight: 1.6 }}>{row[5]}</p>
                <dl className="kv">
                  <dt>Vendor</dt>
                  <dd>{row[1]}</dd>
                  <dt>Product</dt>
                  <dd>{row[2]}</dd>
                  <dt>Added to KEV</dt>
                  <dd>{row[4]}</dd>
                  <dt>Remediation due</dt>
                  <dd>{row[8] || 'not stated'}</dd>
                </dl>
                <div className="divider" />
                <div className="small muted" style={{ marginBottom: 6 }}>
                  Required action
                </div>
                <div className="small">{row[6]}</div>
                <div className="divider" />
                <div className="small">
                  <a href={`https://nvd.nist.gov/vuln/detail/${row[0]}`} target="_blank" rel="noreferrer noopener">
                    NVD record
                  </a>{' '}
                  ·{' '}
                  <a
                    href="https://www.cisa.gov/known-exploited-vulnerabilities-catalog"
                    target="_blank"
                    rel="noreferrer noopener"
                  >
                    CISA KEV catalog
                  </a>
                </div>
              </>
            )}
          </div>
        </section>
      </div>

      <Panel title="Vendors with the most exploited flaws" hint="top 10 in this snapshot">
        <table className="data">
          <tbody>
            {vendors.slice(0, 10).map(([v, n]) => (
              <tr key={v} className="row" onClick={() => setVendor(v)}>
                <td style={{ width: 180 }}>{v}</td>
                <td>
                  <div className="meter" style={{ maxWidth: 420 }}>
                    <i style={{ width: `${(n / vendors[0][1]) * 100}%` }} />
                  </div>
                </td>
                <td className="num" style={{ width: 60 }}>
                  {n}
                </td>
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
    </>
  );
}
