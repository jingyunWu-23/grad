#!/usr/bin/env python3
"""从历史 manifest 固定选取真实模块，另存新扫描和模式覆盖统计。"""
import argparse
import collections
import json
from pathlib import Path
import subprocess
import resource
import time

from percpu.replay import analyzer_snapshot, digest_file

SAMPLES = ('kernel/softirq.c', 'mm/vmstat.c', 'kernel/time/tick-common.c')


def main():
    """统计清单内的源码模式分布，为分批扫描提供选择依据而非漏洞标签。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', type=Path, default=Path('results/manifest.jsonl'))
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--scanner', type=Path, default=Path('build/percpu-check'))
    parser.add_argument('--context-sync', action='store_true')
    parser.add_argument('--linear-traces', action='store_true')
    parser.add_argument('--lifetime-traces', action='store_true')
    args = parser.parse_args()
    project = Path(__file__).resolve().parents[1]
    args.output.mkdir(parents=True, exist_ok=False)
    records = [json.loads(line) for line in args.manifest.read_text().splitlines()]
    selected = [next(r for r in records if r['source'].endswith('/' + suffix))
                for suffix in SAMPLES]
    manifest = []
    counts = {}
    scanner_options = ['--context-sync'] if args.context_sync else []
    if args.linear_traces:
        scanner_options.append('--linear-traces')
    if args.lifetime_traces:
        scanner_options.append('--lifetime-traces')
    for suffix, record in zip(SAMPLES, selected):
        output = args.output / (suffix.replace('/', '_') + '.jsonl')
        start = time.monotonic()
        with output.open('w') as stream:
            subprocess.run([str(args.scanner.resolve()), record['ir']] + scanner_options,
                           stdout=stream, check=True, timeout=60)
        elapsed = time.monotonic() - start
        events = [json.loads(line) for line in output.read_text().splitlines()]
        kinds = collections.Counter(event['kind'] for event in events)
        selectors = collections.Counter(event.get('cpu_selector', 'UNKNOWN')
                                        for event in events if event['kind'] == 'access')
        counts[suffix] = {'kinds': kinds, 'access_cpu_selectors': selectors,
                          'scan_wall_seconds': elapsed,
                          'lifetime_trace_status':collections.Counter(event['lifetime_trace']['status'] for event in events
                                                                      if event['kind'] == 'function' and 'lifetime_trace' in event),
                          'lifetime_trace_unknown_reasons':collections.Counter(event['lifetime_trace']['reason'] for event in events
                                                                              if event['kind'] == 'function' and event.get(
                                                                                  'lifetime_trace',
                                                                                  {}
                                                                              ).get('status') == 'UNKNOWN'),
                          'trace_status': collections.Counter(event['linear_trace']['status'] for event in events
                                                              if event['kind'] == 'function' and 'linear_trace' in event),
                          'trace_unknown_reasons': collections.Counter(event['linear_trace']['reason'] for event in events
                                                                      if event['kind'] == 'function' and
                                                                      event.get(
                                                                          'linear_trace',
                                                                          {}
                                                                      ).get('status') == 'UNKNOWN')}
        manifest.append({**record, 'index': str(output.resolve()),
                         'ir_sha256': digest_file(record['ir']), 'scan_returncode': 0,
                         'scan_command':[
                             str(args.scanner.resolve()),
                             record['ir']
                         ]+scanner_options})
    (args.output / 'manifest.jsonl').write_text(''.join(json.dumps(r, ensure_ascii=False) + '\n'
                                                    for r in manifest))
    summary = {'selection_rule': list(SAMPLES), 'modules': counts,
               'scanner_options':scanner_options,
               'peak_scanner_child_rss_kib':resource.getrusage(resource.RUSAGE_CHILDREN).ru_maxrss,
               'analyzer': analyzer_snapshot(project, args.scanner),
               'scope': 'development samples; not an independent evaluation set'}
    (args.output / 'patterns.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2))
    print(json.dumps(counts, ensure_ascii=False, indent=2))


if __name__ == '__main__':
    main()
