#!/usr/bin/env python3
"""保存离线不变量校验与全部有限无环路径的轨迹/约束/反例。"""
import argparse
import json
from pathlib import Path

from percpu.model_interface import run_offline, strict_json
from percpu.path_review import review_paths


def main():
    """连接显式初值与实例关系，输出全部有限路径的验证结果和缺口。"""
    parser = argparse.ArgumentParser()
    for name in ('input', 'response', 'index', 'contexts', 'initial', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--instance', choices=['SAME', 'UNKNOWN'], default='UNKNOWN')
    parser.add_argument('--solver', type=Path, default=Path('build/percpu-smt'))
    args = parser.parse_args()
    validation = run_offline(args.input, args.response, args.output)
    indexed = [json.loads(line) for line in (args.index / 'events.jsonl').read_text().splitlines()]
    bound = [json.loads(line) for line in (args.contexts / 'access_events.jsonl').read_text().splitlines()]
    records, summary = review_paths(strict_json(args.input.read_text()), validation, indexed, bound,
                                     strict_json(args.initial.read_text()), args.instance, args.solver.resolve())
    for index, record in enumerate(records):
        destination = args.output / f'path-{index:03}'
        destination.mkdir(exist_ok=True)
        (destination / 'record.json').write_text(json.dumps(record, ensure_ascii=False, indent=2))
        if 'smtlib' in record['result']:
            (destination / 'constraints.smt2').write_text(record['result']['smtlib'])
    (args.output / 'path-summary.json').write_text(json.dumps(
        summary,
        ensure_ascii=False,
        indent=2
    ))
    print(json.dumps(summary, ensure_ascii=False))
    return 0 if validation['accepted'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
