import { useMemo, useState } from 'react';
import type { Datasets } from '../App';
import { Panel, Empty, Severity } from '../components/ui';
import { extractEntities, groupByKind, KIND_LABEL, splitSentences } from '../lib/extract';
import type { Entity } from '../lib/extract';
import { cveIndex, fmtDate } from '../data/load';
import { cvesForProduct, kevFor, productIndex } from '../lib/cve';
import { AttackIndex } from '../lib/attack';
import { extractTimeline, summarise } from '../lib/summarize';
import { answerQuestion, buildCorpus, createCorpus, STRATEGY_LABEL } from '../lib/answer';
import { CountUp } from '../components/CountUp';
import { SAMPLE_REPORT } from '../data/sample';

const KIND_ORDER: Array<Entity['kind']> = ['cve', 'technique', 'product', 'ipv4', 'domain', 'url', 'hash', 'email', 'port', 'cvss'];

function ReportText(props: {
  text: string;
  entities: Entity[];
  active: number | null;
  onPick: (start: number) => void;
}) {
  const { text, entities, active } = props;
  const nodes: React.ReactNode[] = [];
  let cursor = 0;
  entities.forEach((e, i) => {
    if (e.start < cursor) return;
    if (e.start > cursor) nodes.push(text.slice(cursor, e.start));
    const on = active === e.start;
    nodes.push(
      <mark
        key={`${e.start}-${i}`}
        id={`span-${e.start}`}
        className={on ? 'active flash' : undefined}
        title={`${KIND_LABEL[e.kind]} · recognised by ${e.via}`}
        onClick={() => props.onPick(e.start)}
        onKeyDown={(ev) => {
          if (ev.key === 'Enter' || ev.key === ' ') {
            ev.preventDefault();
            props.onPick(e.start);
          }
        }}
        tabIndex={0}
        role="button"
        aria-label={`${KIND_LABEL[e.kind]} ${e.value}, jump to it in the report`}
        style={{ cursor: 'pointer' }}
      >
        {text.slice(e.start, e.end)}
      </mark>,
    );
    cursor = e.end;
  });
  nodes.push(text.slice(cursor));
  return <div className="report-text">{nodes}</div>;
}


function Ramp(props: {
  text: string;
  entities: Entity[];
  active: number | null;
  onPick: (start: number) => void;
}) {
  const { text, entities, active } = props;
  const total = Math.max(1, text.length);
  const marks = entities.filter((e) => ['cve', 'technique', 'ipv4', 'domain', 'hash'].includes(e.kind));
  return (
    <div className="ramp-wrap">
      <div className="ramp-head">
        <h2>Where it sits in the report</h2>
        <span className="hint">every identifier, plotted by its position in the text</span>
        <span className="legend">
          <span><i style={{ background: 'var(--signal)' }} />CVE</span>
          <span><i style={{ background: 'var(--ink)' }} />ATT&amp;CK</span>
          <span><i style={{ background: '#9aa6b0' }} />indicator</span>
        </span>
      </div>
      <div className="ramp">
        <div className="track" />
        {marks.map((e, i) => {
          const left = (e.start / total) * 100;
          const cls = e.kind === 'cve' ? 'cve' : e.kind === 'technique' ? 'technique' : 'ioc';
          const label = e.kind === 'cve' || e.kind === 'technique' ? e.value : '';
          return (
            <button
              key={`${e.start}-${i}`}
              className={`tick ${cls}`}
              style={{ left: `${Math.min(99.4, left)}%` }}
              onClick={() => props.onPick(e.start)}
              aria-current={active === e.start}
              title={`${KIND_LABEL[e.kind]}: ${e.value}`}
            >
              <span className="stem" />
              <span className="dot" />
              {label ? <span className="lab">{label}</span> : null}
            </button>
          );
        })}
      </div>
    </div>
  );
}

export default function DeskView(props: {
  data: Datasets;
  report: string;
  setReport: (s: string) => void;
  onOpenCves: () => void;
}) {
  const { data } = props;
  const [draft, setDraft] = useState(props.report);
  const [analysed, setAnalysed] = useState(props.report);
  const [active, setActive] = useState<number | null>(null);
  const [open, setOpen] = useState(false);
  const [question, setQuestion] = useState('Is this vulnerability known exploited, and what should we patch first?');

  const products = useMemo(() => productIndex(data.cves), [data.cves]);
  const attackIdx = useMemo(() => new AttackIndex(data.attack), [data.attack]);
  const index = useMemo(() => cveIndex(data.cves), [data.cves]);

  const analysis = useMemo(() => {
    const text = analysed.trim();
    if (!text) return null;
    const entities = extractEntities(text, products);
    const kinds = groupByKind(entities);
    const ids = kinds.get('cve') ?? [];
    const rows = ids.map((id) => index.get(id)).filter((r): r is NonNullable<typeof r> => Boolean(r));
    const unknown = ids.filter((id) => !index.has(id));
    const techs = attackIdx.match(text, 10);
    const summary = summarise(text, entities, 5);
    const timeline = extractTimeline(text);
    const kevHits = kevFor(data.kev.rows, ids);
    const productHits = (kinds.get('product') ?? [])
      .map((p) => ({ product: p, rows: cvesForProduct(data.cves, p, 3) }))
      .filter((p) => p.rows.length > 0);
    return { entities, kinds, ids, rows, unknown, techs, summary, timeline, kevHits, productHits, sentences: splitSentences(text) };
  }, [analysed, products, attackIdx, data, index]);

  const corpus = useMemo(() => {
    const sentences = analysis?.sentences.map((s) => s.text) ?? [];
    return createCorpus(
      buildCorpus({
        cves: data.cves.rows,
        kev: data.kev.rows,
        techniques: data.attack.techniques,
        reportSentences: sentences,
      }),
    );
  }, [analysis, data]);

  const [answer, setAnswer] = useState<ReturnType<typeof answerQuestion> | null>(null);
  const [asked, setAsked] = useState('');

  const ask = () => {
    if (!question.trim()) return;
    setAnswer(answerQuestion(question, corpus, 'verified'));
    setAsked(question);
  };

  const run = () => {
    setAnalysed(draft);
    props.setReport(draft);
    setActive(null);
    setAnswer(null);
    setOpen(false);
  };

  const pick = (start: number) => {
    setActive(start);
    document.getElementById(`span-${start}`)?.scrollIntoView({ block: 'center', behavior: 'smooth' });
  };

  return (
    <>
      <div className="case-head dark">
        <div className="titles">
          <div className="kicker">
            <span>01 · Desk</span>
            <span className="rule" />
            <span>{analysis ? `${analysis.sentences.length} sentences read` : 'nothing loaded'}</span>
            {analysed === SAMPLE_REPORT ? <span className="chip">sample report</span> : null}
          </div>
          <h1>{(analysed.trim().split('\n')[0] ?? '').slice(0, 120) || 'No report loaded'}</h1>
          <div className="sub">
            {analysis
              ? `${analysed.trim().split(/\s+/).length} words · ${analysis.rows.length} CVEs resolved · ${analysis.techs.length} ATT&CK matches · computed in this tab`
              : 'Paste an incident report, an advisory or a vendor bulletin to begin.'}
          </div>
        </div>
        <div className="actions">
          <button className="btn ghost sm" onClick={() => setOpen((v) => !v)}>
            {open ? 'Hide source' : 'Edit source'}
          </button>
          <button
            className="btn ghost sm"
            onClick={() => {
              setDraft(SAMPLE_REPORT);
              setAnalysed(SAMPLE_REPORT);
              props.setReport(SAMPLE_REPORT);
              setAnswer(null);
            }}
          >
            Sample
          </button>
          <button className="btn signal sm" onClick={run} disabled={draft === analysed}>
            {draft === analysed ? 'Analysed' : 'Analyse edits'}
          </button>
        </div>
      </div>

      {open ? (
        <div className="source-drawer" style={{ marginBottom: 14 }}>
          <div className="inner">
            <label className="field">
              <span>Report text</span>
              <textarea
                value={draft}
                onChange={(e) => setDraft(e.target.value)}
                rows={8}
                spellCheck={false}
                placeholder="Paste the report here."
              />
            </label>
            <div className="small muted">
              {draft.trim().split(/\s+/).filter(Boolean).length} words ·{' '}
              {draft === analysed ? 'analysis is current' : 'edits not analysed yet'} ·{' '}
              <button className="linkish" onClick={() => setDraft('')}>
                clear
              </button>
            </div>
          </div>
        </div>
      ) : null}

      {!analysis ? (
        <Panel title="Findings">
          <Empty title="Nothing to read yet">
            Paste a report above and press Analyse. The sample report shows what the desk does with a real one.
          </Empty>
        </Panel>
      ) : (
        <>
          <div className="statstrip">
            <div>
              <div className="k">CVEs named</div>
              <div className="v">
                <CountUp value={analysis.rows.length} /> <small>of {analysis.ids.length} ids</small>
              </div>
            </div>
            <div>
              <div className="k">Known exploited</div>
              <div className="v">
                <CountUp value={analysis.kevHits.size} /> <small>in CISA KEV</small>
              </div>
            </div>
            <div>
              <div className="k">ATT&amp;CK techniques</div>
              <div className="v">
                <CountUp value={analysis.techs.length} /> <small>lexical match</small>
              </div>
            </div>
            <div>
              <div className="k">Indicators</div>
              <div className="v">
                {analysis.entities.filter((e) => ['ipv4', 'domain', 'url', 'hash', 'email'].includes(e.kind)).length}{' '}
                <small>IPs, domains, hashes</small>
              </div>
            </div>
            <div>
              <div className="k">Summary</div>
              <div className="v">
                {analysis.summary.lines.length} <small>of {analysis.summary.total} sentences</small>
              </div>
            </div>
          </div>

          <Ramp text={analysed} entities={analysis.entities} active={active} onPick={pick} />

          <div className="desk">
            <section>
              <div className="col-head">
                <span>Report</span>
                <span className="right">{analysis.entities.length} spans recognised</span>
              </div>
              <ReportText text={analysed} entities={analysis.entities} active={active} onPick={pick} />
            </section>
            <section>
              <div className="col-head">
                <span>Findings</span>
                <span className="right">click a line to locate it</span>
              </div>
              <div className="findings">
                {analysis.rows.length === 0 && analysis.techs.length === 0 ? (
                  <Empty title="No identifiers found">
                    This text contains no CVE ids and no behaviour the indicator lexicon recognises.
                  </Empty>
                ) : null}

                {analysis.rows.map((row) => {
                  const kev = analysis.kevHits.get(row[0]);
                  const span = analysis.entities.find((e) => e.kind === 'cve' && e.value === row[0]);
                  return (
                    <div className={`finding sev-${(row[3] ?? "unscored").toLowerCase()}`} key={row[0]}>
                      <div className="top">
                        <span className="chip mono dark">{row[0]}</span>
                        <Severity value={row[3]} score={row[2]} />
                        {kev ? <span className="chip signal">in CISA KEV</span> : null}
                        <span className="muted small" style={{ marginLeft: 'auto' }}>
                          {fmtDate(row[1])}
                        </span>
                      </div>
                      <div className="claim">{row[5].split(/(?<=\.)\s/)[0]}</div>
                      <div className="why">
                        {row[7].length ? <>product: {row[7].join(', ')} · </> : null}
                        {row[6].length ? <>{row[6].join(', ')} · </> : null}
                        {span ? (
                          <button className="cite" onClick={() => pick(span.start)}>
                            line {analysed.slice(0, span.start).split('\n').length}
                          </button>
                        ) : (
                          'cited by id'
                        )}
                      </div>
                      {kev ? (
                        <div className="why">
                          KEV added {fmtDate(kev[4])} · due {fmtDate(kev[8])} · ransomware use: {kev[7]}
                        </div>
                      ) : null}
                    </div>
                  );
                })}

                {analysis.unknown.length ? (
                  <div className="finding">
                    <div className="top">
                      <span className="chip">not in snapshot</span>
                    </div>
                    <div className="claim">
                      {analysis.unknown.join(', ')}{' '}
                      <span className="muted">
                        — the id is valid grammar but this snapshot (recent feed) does not carry the record, so nothing
                        is claimed about it.
                      </span>
                    </div>
                  </div>
                ) : null}

                {analysis.techs.map((t) => (
                  <div className="finding sev-technique" key={t.id}>
                    <div className="top">
                      <span className="chip mono">{t.id}</span>
                      <span style={{ fontWeight: 600 }}>{t.name}</span>
                      <span className="muted small" style={{ marginLeft: 'auto' }}>
                        {t.tactics.join(' · ')}
                      </span>
                    </div>
                    <div className="why">{t.reasons[0]}</div>
                  </div>
                ))}
              </div>
            </section>
          </div>

          <div className="grid-2" style={{ marginTop: 18 }}>
            <Panel title="Summary" hint={`${analysis.summary.lines.length} of ${analysis.summary.total} sentences kept`}>
              {analysis.summary.lines.map((line, i) => (
                <div key={i} style={{ marginBottom: 12 }}>
                  <div style={{ fontSize: 13.5, lineHeight: 1.55 }}>
                    <button className="cite" onClick={() => pick(line.start)}>
                      {i + 1}
                    </button>{' '}
                    {line.text}
                  </div>
                  <div className="small muted" style={{ marginTop: 2 }}>
                    kept because: {line.because.join('; ') || 'position in the report'} · score {line.score}
                  </div>
                </div>
              ))}
              {analysis.summary.lines.length === 0 ? <Empty title="Nothing worth summarising" /> : null}
            </Panel>

            <Panel title="Ask this corpus" hint="retrieval + extraction, every claim cited">
              <label className="field">
                <span>Question</span>
                <input
                  type="text"
                  value={question}
                  onChange={(e) => setQuestion(e.target.value)}
                  onKeyDown={(e) => {
                    if (e.key === 'Enter') ask();
                  }}
                  placeholder="e.g. which technique describes credential dumping?"
                />
              </label>
              <button className="btn sm" onClick={ask} disabled={!question.trim()}>
                Ask
              </button>
              <div className="divider" />
              {!answer ? (
                <div className="small muted">
                  The corpus is {corpus.docs.length.toLocaleString()} passages: every CVE in the snapshot, every KEV entry,
                  every ATT&amp;CK technique, and the {analysis.sentences.length} sentences of this report.
                </div>
              ) : answer.insufficient ? (
                <Empty title="No evidence answers this">
                  {answer.note} The engine returns nothing rather than a plausible guess.
                </Empty>
              ) : (
                <div className="answer">
                  {answer.claims.map((c, i) => (
                    <p key={i}>
                      {c.text}{' '}
                      {c.citations.map((id) => (
                        <span className="sup" key={id}>
                          [{id}]
                        </span>
                      ))}
                    </p>
                  ))}
                  <div className="small muted">
                    {STRATEGY_LABEL[answer.strategy]} · {answer.note} · every claim scored at least 0.62 token support
                    against the passage it cites.
                  </div>
                  {asked ? <div className="small muted" style={{ marginTop: 4 }}>asked: “{asked}”</div> : null}
                </div>
              )}
            </Panel>
          </div>

          <div className="grid-2">
            <Panel title="Chronology" hint="timestamps found in the text">
              {analysis.timeline.length === 0 ? (
                <Empty title="No timestamps in this text" />
              ) : (
                <table className="data">
                  <thead>
                    <tr>
                      <th style={{ width: 130 }}>When</th>
                      <th>What the report says</th>
                    </tr>
                  </thead>
                  <tbody>
                    {analysis.timeline.slice(0, 12).map((e, i) => (
                      <tr
                        key={i}
                        className="row"
                        tabIndex={0}
                        onClick={() => pick(e.start)}
                        onKeyDown={(ev) => {
                          if (ev.key === 'Enter' || ev.key === ' ') {
                            ev.preventDefault();
                            pick(e.start);
                          }
                        }}
                      >
                        <td className="id">{e.when}</td>
                        <td>{e.text.length > 150 ? `${e.text.slice(0, 150)}…` : e.text}</td>
                      </tr>
                    ))}
                  </tbody>
                </table>
              )}
            </Panel>

            <Panel title="Identifiers" hint="every span the extractor recognised">
              <div className="kv">
                {KIND_ORDER.filter((k) => analysis.kinds.has(k)).map((k) => (
                  <div key={k} style={{ display: 'contents' }}>
                    <dt>{KIND_LABEL[k]}</dt>
                    <dd style={{ display: 'flex', gap: 6, flexWrap: 'wrap' }}>
                      {(analysis.kinds.get(k) ?? []).slice(0, 8).map((v) => (
                        <span className="chip mono" key={v}>
                          {v.length > 46 ? `${v.slice(0, 46)}…` : v}
                        </span>
                      ))}
                      {(analysis.kinds.get(k) ?? []).length > 8 ? (
                        <span className="chip">+{(analysis.kinds.get(k) ?? []).length - 8}</span>
                      ) : null}
                    </dd>
                  </div>
                ))}
              </div>
              {analysis.productHits.length ? (
                <>
                  <div className="divider" />
                  <div className="small muted" style={{ marginBottom: 8 }}>
                    Products named in the report, with their newest CVEs in the snapshot:
                  </div>
                  {analysis.productHits.map((p) => (
                    <div key={p.product} style={{ marginBottom: 10 }}>
                      <span className="chip">{p.product}</span>{' '}
                      {p.rows.map((r) => (
                        <button key={r[0]} className="linkish" style={{ marginRight: 8 }} onClick={props.onOpenCves}>
                          {r[0]}
                        </button>
                      ))}
                    </div>
                  ))}
                </>
              ) : null}
            </Panel>
          </div>
        </>
      )}
    </>
  );
}
