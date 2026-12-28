#!/usr/bin/env python3
"""生成待人工标签、计算已复核子集精度或比较已有消融报告；不自动运行正式实验。"""
import argparse
from pathlib import Path

from percpu.experiment_support import label_template, reviewed_precision, compare_ablations
from percpu.json_io import atomic_json
from percpu.model_interface import strict_json
from percpu.replay import digest_file


def main():
    """显式消费人工输入和报告哈希，拒绝覆盖旧结果。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('labels', 'metrics', 'compare'))
    parser.add_argument('--report', type=Path, action='append', required=True)
    parser.add_argument('--labels', type=Path)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('output exists; choose a new path')
    if args.action != 'compare' and len(args.report) != 1:
        parser.error('labels/metrics require one report')
    if len({path.resolve() for path in args.report}) != len(args.report):
        parser.error('duplicate report paths')
    if args.action == 'compare':
        result = compare_ablations({str(path): strict_json(path.read_text()) for path in args.report})
    else:
        path = args.report[0]
        report = strict_json(path.read_text())
        if args.action == 'labels':
            result = label_template(report, digest_file(path))
        else:
            if args.labels is None:
                parser.error('metrics requires --labels')
            result = reviewed_precision(report, digest_file(path), strict_json(args.labels.read_text()))
    atomic_json(args.output, result)
    print(str(args.output))


if __name__ == '__main__':
    main()
