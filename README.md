# CyberLLM

A security research desk that reads a report, pulls the CVEs and the ATT&CK techniques out of it, and answers
questions only from passages it can quote.

Live: **https://ehabmahmoudramadan-crypto.github.io/cyberllm/**

The name is the brief: an "AI cybersecurity research assistant" with report analysis, CVE retrieval, MITRE ATT&CK
mapping, incident summarisation, threat-intelligence search and evidence-based answers. What it does not have is a
language model. GitHub Pages serves static files, there is no API key behind this page, so instead of pretending,
every feature is either real logic running in your browser or a labelled experiment. The Method page inside the app
is the label.

## What is real

| Feature | How it works |
| --- | --- |
| Report analysis | Regex extraction with character offsets: CVE ids, ATT&CK ids, IPv4, domains, URLs, MD5/SHA1/SHA256, mailboxes, ports, CVSS mentions, plus product names matched against the CPE data in the CVE snapshot. Every highlight points at the span it came from. |
| CVE retrieval | 5,976 records from the NVD CVE API 2.0 recent feed, bundled as JSON, ranked with BM25 in the tab. Filters on severity, CVSS floor, year and known exploitation. |
| ATT&CK mapping | 706 enterprise techniques and 15 tactics from the MITRE STIX bundle. Matching is lexical: technique names in the text plus a 58-entry indicator lexicon (lsass, schtasks, vssadmin, kerberoasting, certutil…) that maps analyst shorthand to technique ids, with the reason kept for every hit. |
| Threat intelligence | The CISA KEV catalog (1,861 entries) with vendor, product, ransomware flag, date added and remediation due date. |
| Incident summarisation | Extractive only. Sentences are scored by identifiers, incident verbs, timestamps and position, then shown unchanged in document order with the reason they were kept. Nothing is rewritten, so nothing can be invented. |
| Evidence-based answers | BM25 retrieval over ~8,500 passages (CVEs, KEV entries, techniques, report sentences), claims cut verbatim from the top passages, each claim carrying its source id, then a 0.62 token-support check before the claim is shown. When retrieval finds nothing above the floor, the answer is "no evidence" rather than a guess. |

## What is not real, and is labelled as such

- **No language model.** There is no generation step, no hosted model and no API call. The research page includes a
  canned-template strategy purely as a baseline, so you can see an ungrounded answer next to a grounded one.
- **No FastAPI backend.** The spec named FastAPI + Postgres + React. A static deploy cannot run a server, so the
  retrieval, extraction, scoring and answer pipeline is plain TypeScript (`src/lib/`) written to port to a service one
  module at a time. Nothing in the UI or this README claims a running server.
- **No model comparison.** Four answering strategies are compared on real, computed metrics. Comparing commercial
  models would need API access this project does not have, so the research page says that instead of inventing a table.

## The research question

Does grounding an answer make it more trustworthy? Twenty hand-written questions — 6 on KEV entries, 6 on CVEs, 6 on
ATT&CK techniques, 2 that this corpus cannot answer — are answered four ways, and every number is computed in the tab
when you open the page:

| Strategy | Accuracy | Top citation | Fact coverage | Unsupported claims | Answered the unanswerable |
| --- | --- | --- | --- | --- | --- |
| Canned template, no retrieval | 0% | 0% | 6% | 100% | 2 / 2 |
| Retrieval, answers without citations | 100% | 0% | 100% | 100% (unverifiable) | 2 / 2 |
| Retrieval + extraction, with citations | 100% | 78% | 100% | 0% | 2 / 2 |
| Retrieval + extraction + support check | 100% | 78% | 100% | 0% | 2 / 2 |

Read the last column before the first. All 18 answerable questions are answered with the right record, but both
questions the corpus cannot answer also came back with an answer: the floor rejects a question with no shared
vocabulary, not one on a nearby topic. That is the honest failure mode of retrieval without a model, and it is the
most useful number on the page.

Caveats that belong with the numbers: 20 items, one author, gold sets checked by reading the records; the support
check is token overlap, not entailment, so it catches claims that drift away from their source but not negation; and
accuracy counts the gold record appearing in the answer, not the quality of the prose.

## Data

Everything is a static snapshot, built once and committed. Nothing is fetched at runtime.

| File | Source | Snapshot |
| --- | --- | --- |
| `public/data/cves.json` | NVD CVE API 2.0, recent feed | 5,976 CVEs, feed timestamp 2026-12-18 |
| `public/data/kev.json` | CISA Known Exploited Vulnerabilities catalog | 1,861 entries, version 2026.12.18 |
| `public/data/attack.json` | MITRE ATT&CK enterprise STIX bundle (attack-stix-data) | 706 techniques, 15 tactics |

Descriptions are trimmed in the bundle (380 characters for CVEs, 900 for techniques, 700 for detection notes) to keep
the page load sane. `scripts/build-data.py` rebuilds all three files from the upstream feeds.

## Stack

React 19, TypeScript, Vite. No UI framework, no chart library, no analytics, no fonts loaded from a CDN at runtime
beyond the three Google Fonts in `index.html`. Tests run on Vitest against the real bundled data.

```bash
npm install
npm test          # 13 tests: extraction, retrieval, ATT&CK matching, summarising, benchmark
npm run build
npm run preview   # http://localhost:4173
python3 scripts/build-data.py   # rebuild the snapshots (needs network + the raw feeds in /tmp)
```

## Layout

```
src/
  data/        dataset loaders, types, the sample report
  lib/         extract.ts, cve.ts, attack.ts, summarize.ts, answer.ts, bench.ts
  views/       Desk, CveView, AttackView, IntelView, ResearchView, MethodView
  components/  panels, stats, meters, empty and loading states
scripts/       build-data.py — the snapshot builder
```

## Licence

MIT.
