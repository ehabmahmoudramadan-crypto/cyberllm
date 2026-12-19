import { useEffect, useMemo, useRef, useState } from 'react';
import type { Datasets } from '../App';
import { Empty, Meter, Panel, Stat } from '../components/ui';
import { buildCorpus, createCorpus, STRATEGY_LABEL } from '../lib/answer';
import type { Strategy } from '../lib/answer';
import { BENCH, runStrategy } from '../lib/bench';
import type { StrategyReport } from '../lib/bench';

const ORDER: Strategy[] = ['template', 'retrieval', 'cited', 'verified'];

export default function ResearchView(props: { data: Datasets; report: string }) {
  const { data } = props;
  const [reports, setReports] = useState<StrategyReport[] | null>(null);
  const [running, setRunning] = useState(false);
  const [openItem, setOpenItem] = useState<string | null>(BENCH[0].id);

  const corpus = useMemo(
    () =>
      createCorpus(
        buildCorpus({
          cves: data.cves.rows,
          kev: data.kev.rows,
          techniques: data.attack.techniques,
          reportSentences: [],
        }),
      ),
    [data],
  );

  const ran = useRef(false);
  const run = () => {
    setRunning(true);
    // let the button paint its busy state before the synchronous bench runs
    setTimeout(() => {
      const out = ORDER.map((s) => runStrategy(s, corpus));
      setReports(out);
      setRunning(false);
    }, 30);
  };

  useEffect(() => {
    if (ran.current) return;
    ran.current = true;
    run();
    // the benchmark runs once on open so the page is never a wall of dashes
    // eslint-disable-next-line react-hooks/exhaustive-deps
  }, []);

  const best = reports ? reports[reports.length - 1] : null;
  const item = openItem ? BENCH.find((b) => b.id === openItem) : undefined;
  const itemResults = reports && item ? reports.map((r) => r.items.find((i) => i.item.id === item.id)!) : [];

  return (
    <>
      <div className="page-head">
        <div className="eyebrow">
          <span>05 · Research</span>
          <span className="rule" />
          <span>{BENCH.length} questions · {ORDER.length} strategies</span>
        </div>
        <h1>Does grounding the answer actually make it more trustworthy?</h1>
        <p className="lede">
          The same question is answered four ways: a canned template with no retrieval, retrieval without citations,
          retrieval with citations, and retrieval with a support check that drops unsupported claims. Every number below
          is computed when you press run, on the corpus already in this tab.
        </p>
      </div>

      <Panel
        title="Benchmark"
        hint={`${BENCH.length} hand-written questions, ${BENCH.filter((b) => b.unanswerable).length} of them unanswerable from this corpus · runs on open`}
        right={
          <button className="btn signal sm" onClick={run} disabled={running}>
            {running ? 'Running…' : reports ? 'Run again' : 'Run benchmark'}
          </button>
        }
      >
        {!reports ? (
          <div className="small muted">
            Press run. The benchmark issues {BENCH.length * ORDER.length} questions against{' '}
            {corpus.docs.length.toLocaleString()} passages and measures what came back.
          </div>
        ) : (
          <>
            <div className="grid-3" style={{ marginBottom: 16 }}>
              <Stat
                label="Answer accuracy"
                value={`${Math.round((best?.accuracy ?? 0) * 100)}`}
                unit="%"
                foot="gold record cited, for the verified strategy"
              />
              <Stat
                label="Unsupported claims"
                value={`${Math.round((best?.unsupportedRate ?? 0) * 100)}`}
                unit="%"
                foot="of claims shown, share that failed the support check"
              />
              <Stat
                label="Answered the unanswerable"
                value={best?.falseAnswers ?? 0}
                unit={`/ ${BENCH.filter((b) => b.unanswerable).length}`}
                foot="questions this corpus cannot answer"
              />
            </div>

            <table className="data">
              <thead>
                <tr>
                  <th>Strategy</th>
                  <th className="num">Accuracy</th>
                  <th className="num">Top citation</th>
                  <th className="num">Fact coverage</th>
                  <th className="num">Unsupported</th>
                  <th className="num">False answers</th>
                </tr>
              </thead>
              <tbody>
                {reports.map((r) => (
                  <tr key={r.strategy}>
                    <td>
                      <strong>{STRATEGY_LABEL[r.strategy]}</strong>
                      <div className="small muted">
                        {r.strategy === 'template'
                          ? 'no retrieval: the failure mode this page exists to avoid'
                          : r.strategy === 'retrieval'
                            ? 'answers from retrieved passages, citations dropped'
                            : r.strategy === 'cited'
                              ? 'passages quoted, each claim carries its source id'
                              : 'claims that fail the support check are removed'}
                      </div>
                    </td>
                    <td className="num">{Math.round(r.accuracy * 100)}%</td>
                    <td className="num">{Math.round(r.topCitationRate * 100)}%</td>
                    <td className="num">{Math.round(r.coverage * 100)}%</td>
                    <td className="num">{Math.round(r.unsupportedRate * 100)}%</td>
                    <td className="num">{r.falseAnswers}</td>
                  </tr>
                ))}
              </tbody>
            </table>

            <div className="divider" />

            <div className="grid-2">
              <div>
                <div className="small muted" style={{ marginBottom: 6 }}>
                  Accuracy per strategy
                </div>
                {reports.map((r) => (
                  <div key={r.strategy} style={{ marginBottom: 10 }}>
                    <div className="small">{STRATEGY_LABEL[r.strategy]}</div>
                    <Meter
                      value={r.accuracy}
                      tone={r.strategy === 'template' ? 'sim' : 'evidence'}
                      label={`${Math.round(r.accuracy * 100)}% of answerable questions answered with the gold record`}
                    />
                  </div>
                ))}
              </div>
              <div>
                <div className="small muted" style={{ marginBottom: 6 }}>
                  Unsupported claim rate
                </div>
                {reports.map((r) => (
                  <div key={r.strategy} style={{ marginBottom: 10 }}>
                    <div className="small">{STRATEGY_LABEL[r.strategy]}</div>
                    <Meter
                      value={r.unsupportedRate}
                      tone={r.strategy === 'template' ? 'sim' : 'signal'}
                      label={`${Math.round(r.unsupportedRate * 100)}% of claims below 0.62 token support`}
                    />
                  </div>
                ))}
              </div>
            </div>
          </>
        )}
      </Panel>

      {reports ? (
      <Panel title="Per-question results" hint="click a question to read the four answers">
        <table className="data">
          <thead>
            <tr>
              <th>Question</th>
              {ORDER.map((s) => (
                <th key={s} className="num" style={{ width: 92 }}>
                  {s}
                </th>
              ))}
            </tr>
          </thead>
          <tbody>
            {BENCH.map((b) => (
              <tr key={b.id} className="row" aria-selected={openItem === b.id} onClick={() => setOpenItem(b.id)}>
                <td>
                  {b.question}
                  {b.unanswerable ? <span className="chip sim" style={{ marginLeft: 8 }}>no answer in corpus</span> : null}
                </td>
                {ORDER.map((s) => {
                  const r = reports?.find((x) => x.strategy === s)?.items.find((i) => i.item.id === b.id);
                  return (
                    <td key={s} className="num">
                      {!r ? <span className="muted">—</span> : r.hit ? <span style={{ color: 'var(--evidence)' }}>hit</span> : <span className="muted">miss</span>}
                    </td>
                  );
                })}
              </tr>
            ))}
          </tbody>
        </table>
      </Panel>
      ) : (
        <div className="grid-3">
          <div className="stat">
            <div className="label">Step 1 · Retrieve</div>
            <div style={{ fontFamily: 'var(--display)', fontSize: 15, marginBottom: 4 }}>BM25 over 8,500 passages</div>
            <div className="small muted">
              Every CVE description, every KEV entry and every ATT&amp;CK technique is a passage. The question is a
              bag of content words; the ranker returns the four best passages.
            </div>
          </div>
          <div className="stat">
            <div className="label">Step 2 · Extract</div>
            <div style={{ fontFamily: 'var(--display)', fontSize: 15, marginBottom: 4 }}>Claims cut from passages</div>
            <div className="small muted">
              No generation. A claim is the identifying sentence of the passage it came from, kept verbatim so the
              citation is exact.
            </div>
          </div>
          <div className="stat">
            <div className="label">Step 3 · Verify</div>
            <div style={{ fontFamily: 'var(--display)', fontSize: 15, marginBottom: 4 }}>0.62 token support floor</div>
            <div className="small muted">
              Each claim is re-scored against the passage it cites. Below the floor it is dropped, and if nothing
              survives the answer is &ldquo;no evidence&rdquo;.
            </div>
          </div>
        </div>
      )}

      {item && reports ? (
        <Panel title="One question, four answers" hint={item.question}>
          {!reports ? (
            <Empty title="Run the benchmark to fill this in" />
          ) : (
            <div className="grid-2">
              {itemResults.map((r) => (
                <div key={r.answer.strategy} style={{ borderLeft: '2px solid var(--line)', paddingLeft: 12 }}>
                  <div className="small" style={{ fontWeight: 600, marginBottom: 6 }}>
                    {STRATEGY_LABEL[r.answer.strategy]}
                  </div>
                  {r.answer.insufficient ? (
                    <div className="small muted">
                      No answer. {r.answer.note}
                    </div>
                  ) : (
                    <div className="answer small">
                      {r.answer.claims.map((c, i) => (
                        <p key={i} style={{ marginBottom: 8 }}>
                          {c.text}{' '}
                          {c.citations.map((id) => (
                            <span className="sup" key={id}>
                              [{id}]
                            </span>
                          ))}
                          <span className="muted"> · support {c.support.toFixed(2)}</span>
                        </p>
                      ))}
                    </div>
                  )}
                </div>
              ))}
              <div style={{ gridColumn: '1 / -1' }}>
                <div className="divider" />
                <div className="small muted">
                  Gold record: {item.gold.length ? item.gold.join(', ') : 'none — this question cannot be answered from the bundled corpus'}.
                  {item.mustContain ? ` A good answer also mentions “${item.mustContain}”.` : ''}
                </div>
              </div>
            </div>
          )}
        </Panel>
      ) : null}

      <Panel title="What these numbers do not say">
        <ul className="small" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.7 }}>
          <li>{BENCH.length} questions, written by one author against this snapshot, with gold records checked by hand. That is a smoke test, not a leaderboard.</li>
          <li>The support check is token overlap between a claim and the passage it cites, floor 0.62. It catches claims that drift away from their source; it does not understand negation or entailment.</li>
          <li>Accuracy counts the gold record appearing in the answer, either as a citation or as text. It does not grade the prose. Top citation is stricter: the first record the answer cites has to be the gold one.</li>
          <li>
            Both unanswerable questions still got an answer: the floor rejects a question with no shared vocabulary, not
            one on a nearby topic. That number, {best?.falseAnswers ?? 0} of {BENCH.filter((b) => b.unanswerable).length}, is
            the most useful thing on this page.
          </li>
          <li>The template strategy is deliberately bad. It is here to show what an ungrounded answer looks like next to a grounded one, not to represent any real product.</li>
          <li>No commercial model was compared, because none is connected. A comparison with an API model would be a different experiment with a different cost.</li>
        </ul>
      </Panel>
    </>
  );
}
