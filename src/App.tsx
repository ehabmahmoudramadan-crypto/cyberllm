import { useEffect, useState } from 'react';
import { loadAttack, loadCves, loadKev } from './data/load';
import type { AttackDataset, CveDataset, KevDataset } from './data/load';
import { SAMPLE_REPORT } from './data/sample';
import { ErrorBox, Loading } from './components/ui';
import DeskView from './views/DeskView';
import CveView from './views/CveView';
import AttackView from './views/AttackView';
import IntelView from './views/IntelView';
import ResearchView from './views/ResearchView';
import MethodView from './views/MethodView';

export interface Datasets {
  cves: CveDataset;
  kev: KevDataset;
  attack: AttackDataset;
}

const VIEWS = [
  { id: 'desk', label: 'Desk' },
  { id: 'cves', label: 'CVE lookup' },
  { id: 'attack', label: 'ATT&CK map' },
  { id: 'intel', label: 'Exploited' },
  { id: 'research', label: 'Research' },
  { id: 'method', label: 'Method' },
] as const;

type ViewId = (typeof VIEWS)[number]['id'];

const isView = (v: string): v is ViewId => VIEWS.some((x) => x.id === v);

export default function App() {
  const [view, setView] = useState<ViewId>(() => {
    const h = window.location.hash.replace('#', '');
    return isView(h) ? h : 'desk';
  });
  const [data, setData] = useState<Datasets | null>(null);
  const [error, setError] = useState<string | null>(null);
  const [report, setReport] = useState(SAMPLE_REPORT);

  useEffect(() => {
    let alive = true;
    Promise.all([loadCves(), loadKev(), loadAttack()])
      .then(([cves, kev, attack]) => {
        if (alive) setData({ cves, kev, attack });
      })
      .catch((e: Error) => {
        if (alive) setError(e.message);
      });
    return () => {
      alive = false;
    };
  }, []);

  useEffect(() => {
    const onHash = () => {
      const h = window.location.hash.replace('#', '');
      setView(isView(h) ? h : 'desk');
    };
    window.addEventListener('hashchange', onHash);
    return () => window.removeEventListener('hashchange', onHash);
  }, []);

  const go = (id: ViewId) => {
    setView(id);
    if (window.location.hash !== `#${id}`) window.location.hash = id;
    window.scrollTo({ top: 0, behavior: 'instant' as ScrollBehavior });
  };

  return (
    <>
      <div className="topbar">
        <span className="brandmark">
          <span className="dot" aria-hidden="true" />
          CyberLLM
        </span>
        <span className="sep" aria-hidden="true" />
        <span className="meta">
          engine <b>extractive</b> · no model connected
        </span>
        <span className="sep" aria-hidden="true" />
        <span className="meta">
          {data ? (
            <>
              NVD <b>{data.cves.count.toLocaleString()}</b> CVEs · KEV <b>{data.kev.count.toLocaleString()}</b> · ATT&amp;CK{' '}
              <b>{data.attack.count}</b> techniques
            </>
          ) : (
            'loading snapshots…'
          )}
        </span>
        <span className="spacer" />
        <a className="link" href="https://github.com/ehabmahmoudramadan-crypto/cyberllm">
          source
        </a>
      </div>

      <div className="shell">
        <nav className="rail" aria-label="Sections">
          <div className="rail-title">Sections</div>
          <div className="nav">
            {VIEWS.map((v, i) => (
              <button
                key={v.id}
                className="nav-item"
                aria-current={view === v.id ? 'page' : undefined}
                onClick={() => go(v.id)}
              >
                <span className="num">{String(i + 1).padStart(2, '0')}</span>
                <span>{v.label}</span>
                <span className="caret" aria-hidden="true">
                  →
                </span>
              </button>
            ))}
          </div>
          <div className="engine">
            <strong>What answers here</strong>
            BM25 retrieval, pattern extraction and a support check. No API key, no hosted model.
            <br />
            <span className="pill">runs in your browser</span>
          </div>
        </nav>

        <main className="main">
          <div className="main-inner">
            {error ? (
              <ErrorBox>
                The bundled datasets could not be loaded ({error}). The page needs its <code>data/</code> folder next to it.
              </ErrorBox>
            ) : !data ? (
              <Loading what="CVE, KEV and ATT&CK snapshots" />
            ) : view === 'desk' ? (
              <DeskView data={data} report={report} setReport={setReport} onOpenCves={() => go('cves')} />
            ) : view === 'cves' ? (
              <CveView data={data} report={report} />
            ) : view === 'attack' ? (
              <AttackView data={data} report={report} />
            ) : view === 'intel' ? (
              <IntelView data={data} />
            ) : view === 'research' ? (
              <ResearchView data={data} report={report} />
            ) : (
              <MethodView data={data} />
            )}

            <div className="footer-note">
              <span>CyberLLM · built by Ehab Mahmoud</span>
              <span>Snapshots are static files; nothing is fetched from NVD, CISA or MITRE at runtime.</span>
              <span>
                <a href="https://github.com/ehabmahmoudramadan-crypto/cyberllm">github.com/ehabmahmoudramadan-crypto/cyberllm</a>
              </span>
            </div>
          </div>
        </main>
      </div>
    </>
  );
}
