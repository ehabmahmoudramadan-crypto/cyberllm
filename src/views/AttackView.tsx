import { useMemo, useState } from 'react';
import type { Datasets } from '../App';
import { Empty, Panel, Stat } from '../components/ui';
import { AttackIndex } from '../lib/attack';
import type { TechniqueRow } from '../data/load';

const TACTIC_ORDER = [
  'reconnaissance',
  'resource-development',
  'initial-access',
  'execution',
  'persistence',
  'privilege-escalation',
  'defense-evasion',
  'credential-access',
  'discovery',
  'lateral-movement',
  'collection',
  'command-and-control',
  'exfiltration',
  'impact',
];

export default function AttackView(props: { data: Datasets; report: string }) {
  const { data } = props;
  const idx = useMemo(() => new AttackIndex(data.attack), [data.attack]);
  const [q, setQ] = useState('');
  const [selected, setSelected] = useState<string | null>('T1003.001');
  const [onlyHits, setOnlyHits] = useState(true);

  const hits = useMemo(() => idx.match(props.report, 14), [idx, props.report]);
  const hitIds = useMemo(() => new Set(hits.map((h) => h.id)), [hits]);
  // a hit on a sub-technique lights up its parent in the matrix
  const parentHit = useMemo(() => new Set([...hitIds].map((id) => id.split('.')[0])), [hitIds]);
  const isHit = (id: string) => hitIds.has(id) || parentHit.has(id);

  const byTactic = useMemo(() => idx.byTactic(), [idx]);
  const query = q.trim().toLowerCase();
  const searchResults = useMemo(() => {
    if (!query) return [];
    return data.attack.techniques.filter((t) => `${t[0]} ${t[1]}`.toLowerCase().includes(query)).slice(0, 40);
  }, [query, data.attack]);

  const tech: TechniqueRow | undefined = selected ? idx.get(selected) : undefined;
  const children = useMemo(
    () => (selected ? data.attack.techniques.filter((t) => t[0].startsWith(`${selected}.`)) : []),
    [selected, data.attack],
  );
  const parent = selected?.includes('.') ? idx.get(selected.split('.')[0]) : undefined;

  return (
    <>
      <div className="page-head">
        <div className="eyebrow">
          <span>03 · ATT&amp;CK map</span>
          <span className="rule" />
          <span>
            {data.attack.count} enterprise techniques · {idx.tactics.length} tactics
          </span>
        </div>
        <h1>Where the behaviour in your report sits in ATT&amp;CK.</h1>
        <p className="lede">
          The matrix highlights the techniques the current report triggered. Matching is lexical: technique names that
          appear in the text, plus a hand-written indicator lexicon (lsass, schtasks, vssadmin, kerberoasting) that
          points at the technique an analyst would file it under.
        </p>
      </div>

      <div className="grid-3" style={{ marginBottom: 18 }}>
        <Stat label="Triggered by the report" value={hits.length} foot="name or indicator match" />
        <Stat label="Techniques in the snapshot" value={data.attack.count} foot="sub-techniques included" />
        <Stat label="Tactics covered" value={idx.tactics.length} foot="enterprise matrix" />
      </div>

      {hits.length ? (
        <Panel title="Matched in the current report" hint="the same report as the desk">
          <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap' }}>
            {hits.map((h) => (
              <button key={h.id} className="chip signal" style={{ cursor: 'pointer' }} onClick={() => setSelected(h.id)}>
                <span className="mono">{h.id}</span> {h.name} · {h.score.toFixed(1)}
              </button>
            ))}
          </div>
        </Panel>
      ) : null}

      <Panel
        title="Matrix"
        hint="parent techniques; click one for the record"
        right={
          <input
            type="search"
            value={q}
            onChange={(e) => setQ(e.target.value)}
            placeholder="filter techniques…"
            style={{ width: 220 }}
            aria-label="Filter techniques"
          />
        }
      >
        {query ? (
          searchResults.length ? (
            <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
              {searchResults.map((t) => (
                <button
                  key={t[0]}
                  className={`tech-btn ${isHit(t[0]) ? 'hit' : ''}`}
                  style={{ width: 220 }}
                  onClick={() => setSelected(t[0])}
                >
                  <span className="tid">{t[0]}</span>
                  {t[1]}
                </button>
              ))}
            </div>
          ) : (
            <Empty title="No technique name matches that">
              Try a shorter fragment, or a technique id such as T1059.
            </Empty>
          )
        ) : (
          <div className="matrix">
            {TACTIC_ORDER.filter((t) => byTactic.has(t))
              .filter((tac) => !onlyHits || (byTactic.get(tac) ?? []).some((x) => hitIds.has(x[0])))
              .map((tac) => {
              const full = byTactic.get(tac)!;
              const list = onlyHits ? full.filter((t) => isHit(t[0])) : full;
              const meta = data.attack.tactics[tac];
              const hitCount = full.filter((t) => isHit(t[0])).length;
              return (
                <div className="tactic-col" key={tac}>
                  <div className="tactic-name">
                    <span>{meta?.[1] ?? tac}</span>
                    <span>
                      {onlyHits ? (
                        <b style={{ color: 'var(--signal)' }}>{hitCount}</b>
                      ) : (
                        <>
                          {hitCount ? <b style={{ color: 'var(--signal)' }}>{hitCount}</b> : null} / {full.length}
                        </>
                      )}
                    </span>
                  </div>
                  {list.map((t) => (
                    <button
                      key={t[0]}
                      className={`tech-btn ${isHit(t[0]) ? 'hit' : ''}`}
                      onClick={() => setSelected(t[0])}
                      aria-pressed={selected === t[0]}
                    >
                      <span className="tid">{t[0]}</span>
                      {t[1]}
                    </button>
                  ))}
                </div>
              );
            })}
          </div>
        )}
        <div className="divider" />
        <label className="small" style={{ display: 'inline-flex', gap: 8, alignItems: 'center' }}>
          <input type="checkbox" checked={onlyHits} onChange={(e) => setOnlyHits(e.target.checked)} style={{ width: 15, height: 15 }} />
          show only the tactics this report touches
        </label>
      </Panel>

      <Panel title="Technique" hint={parent ? `sub-technique of ${parent[0]} ${parent[1]}` : 'enterprise ATT&CK'}>
        {!tech ? (
          <Empty title="Nothing selected" />
        ) : (
          <div className="grid-2">
            <div>
              <div style={{ display: 'flex', gap: 8, flexWrap: 'wrap', marginBottom: 10 }}>
                <span className="chip mono dark">{tech[0]}</span>
                <span style={{ fontFamily: 'var(--display)', fontSize: 19, fontWeight: 600 }}>{tech[1]}</span>
              </div>
              <p style={{ marginTop: 0, fontSize: 13.5, lineHeight: 1.6 }}>{tech[4]}</p>
              <div className="small muted">
                Description as published in the ATT&amp;CK STIX bundle, trimmed to 900 characters when the snapshot was
                built.
              </div>
            </div>
            <div>
              <dl className="kv">
                <dt>Tactics</dt>
                <dd>{tech[2].map((t) => data.attack.tactics[t]?.[1] ?? t).join(', ')}</dd>
                <dt>Platforms</dt>
                <dd>{tech[3].join(', ') || 'not listed'}</dd>
                <dt>Mitigations</dt>
                <dd>{tech[6]} linked in the bundle</dd>
                <dt>Reference</dt>
                <dd>
                  <a
                    href={`https://attack.mitre.org/techniques/${tech[0].replace('.', '/')}/`}
                    target="_blank"
                    rel="noreferrer noopener"
                  >
                    attack.mitre.org/techniques/{tech[0].replace('.', '/')}
                  </a>
                </dd>
              </dl>
              <div className="divider" />
              <div className="small muted" style={{ marginBottom: 6 }}>
                Detection notes from the bundle
              </div>
              <div className="small">{tech[5] || 'The bundle carries no detection note for this technique.'}</div>
              {children.length ? (
                <>
                  <div className="divider" />
                  <div className="small muted" style={{ marginBottom: 6 }}>
                    Sub-techniques ({children.length})
                  </div>
                  <div style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                    {children.map((c) => (
                      <button key={c[0]} className="chip" style={{ cursor: 'pointer' }} onClick={() => setSelected(c[0])}>
                        <span className="mono">{c[0]}</span> {c[1]}
                      </button>
                    ))}
                  </div>
                </>
              ) : null}
            </div>
          </div>
        )}
      </Panel>
    </>
  );
}
