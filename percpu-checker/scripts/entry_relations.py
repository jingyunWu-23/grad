#!/usr/bin/env python3
"""输出有来源绑定的注册对象关系、跨帧符号指针链及写事务 IRQ 保持证据。"""
import argparse
import json
from pathlib import Path

from percpu.entry_relations import analyze_entry_relations, attach_candidate_relations


def main():
    """不覆盖历史证据，也不自动把关系补证变成全局候选排除。"""
    parser = argparse.ArgumentParser()
    for name in ('manifest', 'graph', 'protocol', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    parser.add_argument('--report', type=Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('new output required')
    result = analyze_entry_relations(args.manifest, args.graph, args.protocol)
    if args.report:
        result = attach_candidate_relations(result, args.report)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(dict(registrations=len(result['registrations']), transports=len(result['object_transport']),
                         writer=result['writer_serialization']['result'], global_safety_proven=False)))


if __name__ == '__main__':
    main()
