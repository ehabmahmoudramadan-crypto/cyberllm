import type { Datasets } from '../App';
import { Panel, Stat } from '../components/ui';
import { fmtDate } from '../data/load';

export default function MethodView(props: { data: Datasets }) {
  const { data } = props;
  return (
    <>
      <div className="page-head">
        <div className="eyebrow">
          <span>06 · Method</span>
          <span className="rule" />
          <span>what runs, what does not</span>
        </div>
        <h1>The honest version of an &ldquo;AI security assistant&rdquo;.</h1>
        <p className="lede">
          GitHub Pages serves static files. There is no Python service, no database and no model endpoint behind this
          page. So instead of pretending, every feature here is either real logic running in your browser or a labelled
          simulation. This page is the label.
        </p>
      </div>

      <Panel title="Feature by feature">
        <table className="data">
          <thead>
            <tr>
              <th style={{ width: 210 }}>Feature</th>
              <th style={{ width: 120 }}>Status</th>
              <th>How it actually works</th>
            </tr>
          </thead>
          <tbody>
            <tr>
              <td>Security report analysis</td>
              <td><span className="chip evidence">real</span></td>
              <td>
                Regular-expression extraction with character offsets over the pasted text, plus a product lookup built
                from the CVE snapshot&rsquo;s CPE data. Every highlight points at the span it came from.
              </td>
            </tr>
            <tr>
              <td>CVE information retrieval</td>
              <td><span className="chip evidence">real</span></td>
              <td>
                {data.cves.count.toLocaleString()} records from the NVD CVE API 2.0 recent feed, bundled as JSON and
                searched with BM25 in the tab. No query leaves the browser.
              </td>
            </tr>
            <tr>
              <td>MITRE ATT&amp;CK mapping</td>
              <td><span className="chip evidence">real</span></td>
              <td>
                {data.attack.count} techniques from the ATT&amp;CK enterprise STIX bundle. Matching is lexical: technique
                names present in the text, plus a {`hand-written`} indicator lexicon of tools and behaviours.
              </td>
            </tr>
            <tr>
              <td>Threat intelligence search</td>
              <td><span className="chip evidence">real</span></td>
              <td>
                The CISA KEV catalog ({data.kev.count} entries) with vendor, product, ransomware flag and remediation due
                date, filtered locally.
              </td>
            </tr>
            <tr>
              <td>Incident summarisation</td>
              <td><span className="chip evidence">real</span></td>
              <td>
                Extractive only: sentences are scored by identifiers, incident verbs, timestamps and position, then shown
                unchanged with the reason they were kept. Nothing is rewritten, so nothing can be invented.
              </td>
            </tr>
            <tr>
              <td>Evidence-based answers</td>
              <td><span className="chip evidence">real</span></td>
              <td>
                BM25 retrieval over the corpus, claims built by extraction from the top passages, each claim carrying its
                source id, then a token-support check at 0.62 before the claim is shown.
              </td>
            </tr>
            <tr>
              <td>&ldquo;LLM&rdquo; response generation</td>
              <td><span className="stamp">not used</span></td>
              <td>
                There is no language model in this build and no API key. The benchmark includes a canned-template
                strategy so you can see what an ungrounded answer looks like next to a grounded one.
              </td>
            </tr>
            <tr>
              <td>FastAPI backend</td>
              <td><span className="chip sim">design only</span></td>
              <td>
                The spec names FastAPI. A static deploy cannot run it, so the retrieval, extraction and scoring code is
                plain TypeScript that would port to a service one file at a time. The README lists the mapping.
              </td>
            </tr>
            <tr>
              <td>Model comparison</td>
              <td><span className="chip sim">limited</span></td>
              <td>
                Four answering strategies are compared on real, computed metrics. Comparing commercial models is not
                possible without API access, and the research page says so instead of inventing a table.
              </td>
            </tr>
          </tbody>
        </table>
      </Panel>

      <div className="grid-3" style={{ marginBottom: 18 }}>
        <Stat label="CVE snapshot" value={data.cves.count.toLocaleString()} foot={`feed timestamp ${fmtDate(data.cves.feedTimestamp.slice(0, 10))}`} />
        <Stat label="KEV catalog" value={data.kev.count.toLocaleString()} foot={`version ${data.kev.catalogVersion}`} />
        <Stat label="ATT&CK techniques" value={data.attack.count} foot="enterprise STIX bundle" />
      </div>

      <Panel title="Sources and their limits">
        <ul className="small" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.75 }}>
          <li>
            <strong>NVD recent feed</strong> ({data.cves.source}). It holds the last few months of CVEs, not the whole
            history, and descriptions are trimmed to 380 characters in the bundle. A CVE older than the feed will come
            back as &ldquo;not in snapshot&rdquo; rather than guessed at.
          </li>
          <li>
            <strong>CISA KEV</strong> ({data.kev.source}, version {data.kev.catalogVersion}). Exploitation is CISA&rsquo;s
            judgement, not a live feed of attacks. Absence from KEV does not mean a flaw is not being exploited.
          </li>
          <li>
            <strong>MITRE ATT&amp;CK</strong> ({data.attack.source}). Descriptions are trimmed to 900 characters and
            detection notes to 700, so a long technique record is shorter here than on attack.mitre.org.
          </li>
          <li>
            <strong>Everything is a snapshot.</strong> The files were built once and committed. The dates above are the
            real dates of the data, not the date you are reading this.
          </li>
        </ul>
      </Panel>

      <Panel title="What it cannot do">
        <ul className="small" style={{ margin: 0, paddingLeft: 18, lineHeight: 1.75 }}>
          <li>It cannot decide whether a report is true. It reports what the text says and what the records say.</li>
          <li>It cannot map behaviour it has no words for. If a report describes a novel technique without naming a tool, the lexicon will miss it.</li>
          <li>It cannot rank severity by your environment. CVSS is the vendor&rsquo;s score, and it is shown as such.</li>
          <li>It cannot answer questions outside the bundled corpus. That is a deliberate failure: an empty answer beats a confident wrong one.</li>
        </ul>
      </Panel>
    </>
  );
}
