#!/usr/bin/env python3
"""将已有机器报告导出为可读的相对路径视图，不联网、不重跑分析或覆盖原始证据。"""
import argparse
from pathlib import Path

from percpu.model_interface import strict_json
from percpu.reporting import write_reports


def main():
    """证据按原报告目录读取，新的报告和索引保存到独立目录。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--report', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('output already exists; select a new directory')
    report = strict_json(args.report.read_text())
    write_reports(report, args.output, args.report.resolve().parent)
    print('Saved report.md, evidence-index.json and report-view.json; no analysis or model calls')


if __name__ == '__main__':
    main()
