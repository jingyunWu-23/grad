#!/usr/bin/env python3
"""汇总轻量调用者扫描，直接调用、函数指针及回调按证据强度分别保存。"""
import argparse
import json
from pathlib import Path

from percpu.reverse_callers import build_reverse_index


def main():
    """不覆盖历史索引，也不把源码筛选范围冒记成全内核证明。"""
    parser = argparse.ArgumentParser()
    for name in ('manifest', 'source-root', 'target-source', 'targets', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--roots', nargs='*', default=[])
    parser.add_argument('--depth', type=int, default=16)
    parser.add_argument('--path-budget', type=int, default=128)
    args = parser.parse_args()
    if args.output.exists() or min(args.depth, args.path_budget) <= 0:
        parser.error('new output and positive budgets required')
    result = build_reverse_index(args.manifest, args.source_root, json.loads(args.targets.read_text()),
                                 args.target_source, args.roots, args.depth, args.path_budget)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(dict(modules=len(result['modules']), functions=len(result['functions']), edges=len(result['edges']),
                         targets=len(result['targets']), gaps=len(result['gaps']))))


if __name__ == '__main__':
    main()
