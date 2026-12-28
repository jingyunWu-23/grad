#!/usr/bin/env python3
"""验证静态调用者复核材料，输出逐候选补证并保留历史报告。"""
import argparse
import json
from pathlib import Path

from percpu.caller_review import review_callers


def main():
    """所有来源和图引用验证成功后才写入新文件。"""
    parser = argparse.ArgumentParser()
    for name in ('graph', 'report', 'contracts', 'output'):
        parser.add_argument('--' + name, required=True, type=Path)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('new output required')
    result = review_callers(args.graph, args.report, args.contracts)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(dict(contracts=len(result['contracts']), candidates=len(result['candidates']), global_safety_proven=False)))


if __name__ == '__main__':
    main()
