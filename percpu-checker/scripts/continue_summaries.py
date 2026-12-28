#!/usr/bin/env python3
"""显式执行有界摘要补扫并重建任务，不自动启动正式内核实验或在线模型调用。"""
import argparse
import json
from pathlib import Path

from percpu.summary_supplement import continue_summaries


def main():
    """输入必须指定原分析、原清单及绑定数据库，全部写入新的输出目录。"""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('analysis', 'manifest', 'database', 'source-root', 'config', 'scanner', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--rounds', type=int, default=4)
    parser.add_argument('--command-budget', type=int, default=128)
    parser.add_argument('--jobs', type=int, default=1)
    parser.add_argument('--entries', type=Path, help='显式重用入口契约；不从旧报告猜测入口')
    args = parser.parse_args()
    result = continue_summaries(args.analysis, args.manifest, args.database, args.source_root,
                                args.config, args.scanner, args.output, args.rounds,
                                args.command_budget, args.jobs, args.entries)
    print(json.dumps(result, ensure_ascii=False))
    return 1 if result['status'] in ('REPLAY_FAILED', 'ANALYSIS_FAILED') else 0


if __name__ == '__main__':
    raise SystemExit(main())
