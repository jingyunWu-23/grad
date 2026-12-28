#!/usr/bin/env python3
"""将带 ID 的访问索引绑定到入口，并输出中断冲突初筛。"""
import argparse
import json
from pathlib import Path

from percpu.contexts import bind_contexts, field_conflicts


def main():
    """读取入口证据并绑定访问上下文，缺少来源时保留诊断而不推断中断类型。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--events', type=Path, required=True)
    parser.add_argument('--entries', type=Path, help='人工入口 JSON 数组；每项 function_id/context/evidence')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--max-depth', type=int, default=8)
    args = parser.parse_args()
    events = [json.loads(line) for line in args.events.read_text().splitlines()]
    entries = json.loads(args.entries.read_text()) if args.entries else []
    bound, diagnostics = bind_contexts(events, entries, args.max_depth)
    pairs = field_conflicts(bound)
    args.output.mkdir(parents=True, exist_ok=True)
    for name, records in [('access_events', bound), ('pairs', pairs), ('diagnostics', diagnostics)]:
        (args.output / (name + '.jsonl')).write_text(''.join(json.dumps(
            r,
            ensure_ascii=False
        ) + '\n'
                                                         for r in records))
    print(json.dumps({'access_events': len(bound), 'pairs': len(pairs), 'unknown': sum(item['kind'] == 'context_unknown' for item in diagnostics),
                      'filtered': sum(item['kind'] == 'context_filtered' for item in diagnostics)}))


if __name__ == '__main__':
    main()
