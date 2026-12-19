import gzip, json, os

OUT = 'public/data'

# ---------- CVE snapshot (NVD 2.0 recent feed) ----------
d = json.load(gzip.open('/tmp/nvd-recent.json.gz'))
kev = json.load(open('/tmp/kev.json'))
kev_ids = {v['cveID'] for v in kev['vulnerabilities']}

def cvss(cve):
    m = cve.get('metrics', {})
    for k in ('cvssMetricV31', 'cvssMetricV40', 'cvssMetricV30', 'cvssMetricV2'):
        arr = m.get(k)
        if arr:
            cd = arr[0].get('cvssData', {})
            return cd.get('baseScore'), cd.get('baseSeverity') or arr[0].get('baseSeverity'), cd.get('vectorString')
    return None, None, None

rows = []
for v in d['vulnerabilities']:
    c = v['cve']
    desc = next((x['value'] for x in c.get('descriptions', []) if x['lang'] == 'en'), '')
    if not desc:
        continue
    score, sev, vec = cvss(c)
    cwes = sorted({dd['value'] for w in c.get('weaknesses', []) for dd in w.get('description', []) if dd['value'].startswith('CWE')})
    prods = set()
    for conf in c.get('configurations', []) or []:
        for node in conf.get('nodes', []):
            for m in node.get('cpeMatch', []):
                crit = m.get('criteria', '')
                parts = crit.split(':')
                if len(parts) > 4:
                    prods.add((parts[3] + ' ' + parts[4]).replace('_', ' '))
    refs = [r['url'] for r in c.get('references', [])][:2]
    rows.append([
        c['id'], (c.get('published') or '')[:10], score, sev, vec,
        desc[:380], cwes[:4], sorted(prods)[:2], refs, 1 if c['id'] in kev_ids else 0,
    ])

rows.sort(key=lambda r: r[1], reverse=True)
json.dump({'source': 'NVD CVE API 2.0 recent feed', 'feedTimestamp': d.get('timestamp'), 'count': len(rows), 'rows': rows},
          open(f'{OUT}/cves.json', 'w'), separators=(',', ':'))
print('cves', len(rows), os.path.getsize(f'{OUT}/cves.json') // 1024, 'KB')

# ---------- CISA KEV ----------
krows = [[v['cveID'], v['vendorProject'], v['product'], v['vulnerabilityName'][:160], v['dateAdded'],
          v.get('shortDescription', '')[:240], v.get('requiredAction', '')[:200],
          v.get('knownRansomwareCampaignUse', 'Unknown'), v.get('dueDate','')] for v in kev['vulnerabilities']]
krows.sort(key=lambda r: r[4], reverse=True)
json.dump({'source': 'CISA Known Exploited Vulnerabilities catalog', 'catalogVersion': kev.get('catalogVersion'),
           'dateReleased': kev.get('dateReleased'), 'count': len(krows), 'rows': krows},
          open(f'{OUT}/kev.json', 'w'), separators=(',', ':'))
print('kev', len(krows), os.path.getsize(f'{OUT}/kev.json') // 1024, 'KB')

# ---------- MITRE ATT&CK enterprise techniques ----------
a = json.load(open('/tmp/attack.json'))
techs = []
tactics = {}
for o in a['objects']:
    if o.get('type') == 'attack-pattern':
        if o.get('revoked') or o.get('x_mitre_deprecated'):
            continue
        ext = [r['external_id'] for r in o.get('external_references', []) if r.get('external_id', '').startswith('T')]
        if not ext:
            continue
        phases = [p['phase_name'] for p in o.get('kill_chain_phases', [])]
        techs.append([
            ext[0], o['name'], phases,
            [p for p in o.get('x_mitre_platforms', [])],
            (o.get('description') or '')[:900],
            (o.get('x_mitre_detection') or '')[:700],
            len(o.get('x_mitre_mitigations', []) or []),
        ])
    elif o.get('type') == 'x-mitre-tactic':
        ext = [r['external_id'] for r in o.get('external_references', []) if r.get('external_id', '').startswith('TA')]
        if ext:
            tactics[o['x_mitre_shortname']] = [ext[0], o['name'], o.get('description', '')[:300]]
techs.sort(key=lambda r: r[0])
json.dump({'source': 'MITRE ATT&CK enterprise STIX (attack-stix-data)', 'attackVersion': a.get('spec_version'),
           'count': len(techs), 'tactics': tactics, 'techniques': techs},
          open(f'{OUT}/attack.json', 'w'), separators=(',', ':'))
print('techniques', len(techs), 'tactics', len(tactics), os.path.getsize(f'{OUT}/attack.json') // 1024, 'KB')
