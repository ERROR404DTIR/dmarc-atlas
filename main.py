#!/usr/bin/env python3
"""Local DMARC aggregate report reader."""
from __future__ import annotations
import argparse, csv, gzip, io, json, sys, zipfile
from pathlib import Path
import xml.etree.ElementTree as ET

def load_bytes(path: Path) -> bytes:
    data = path.read_bytes()
    if path.suffix.lower() == '.gz': return gzip.decompress(data)
    if path.suffix.lower() == '.zip':
        with zipfile.ZipFile(io.BytesIO(data)) as z:
            names = [n for n in z.namelist() if n.lower().endswith('.xml') and not n.endswith('/')]
            if not names: raise ValueError('ZIP contains no XML report')
            return z.read(names[0])
    return data

def parse_report(data: bytes) -> dict:
    root = ET.fromstring(data)
    def val(node, path, default=''):
        found = node.find(path)
        return found.text.strip() if found is not None and found.text else default
    records=[]
    for rec in root.findall('./record'):
        row=rec.find('row'); policy=row.find('policy_evaluated') if row is not None else None
        auth=rec.find('auth_results')
        dkim=[] if auth is None else auth.findall('dkim')
        spf=[] if auth is None else auth.findall('spf')
        records.append({
          'source_ip': val(row,'source_ip'), 'count': int(val(row,'count','0') or 0),
          'disposition': val(policy,'disposition') if policy is not None else '',
          'dkim': ','.join(val(x,'result') for x in dkim),
          'spf': ','.join(val(x,'result') for x in spf),
          'header_from': val(policy,'header_from') if policy is not None else '',
          'envelope_from': val(policy,'envelope_from') if policy is not None else ''})
    return {'org_name':val(root,'report_metadata/org_name'),
      'report_id':val(root,'report_metadata/report_id'),
      'date_begin':val(root,'report_metadata/date_range/begin'),
      'date_end':val(root,'report_metadata/date_range/end'),
      'domain':val(root,'policy_published/domain'), 'records':records,
      'message_count':sum(x['count'] for x in records)}

def main(argv=None):
    ap=argparse.ArgumentParser(description='Inspect a DMARC aggregate XML, .gz or .zip report locally.')
    ap.add_argument('report',type=Path); ap.add_argument('--json',action='store_true'); ap.add_argument('--csv',type=Path)
    args=ap.parse_args(argv)
    try: report=parse_report(load_bytes(args.report))
    except (OSError,ValueError,ET.ParseError,zipfile.BadZipFile) as e:
        print(f'error: {e}',file=sys.stderr); return 2
    if args.csv:
        with args.csv.open('w',newline='',encoding='utf-8') as f:
            w=csv.DictWriter(f,fieldnames=list(report['records'][0]) if report['records'] else ['source_ip','count','disposition','dkim','spf','header_from','envelope_from'])
            w.writeheader(); w.writerows(report['records'])
    if args.json: print(json.dumps(report,indent=2))
    else:
        print(f"{report['org_name']} | {report['domain']} | {report['message_count']} messages")
        print(f"Report {report['report_id']} ({report['date_begin']}–{report['date_end']})")
        for r in report['records']: print(f"{r['source_ip']:>16}  {r['count']:>6}  DKIM={r['dkim'] or '-'} SPF={r['spf'] or '-'}  {r['disposition']}")
        if args.csv: print(f'CSV written: {args.csv}')
    return 0
if __name__=='__main__': raise SystemExit(main())
