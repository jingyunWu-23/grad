#!/usr/bin/env python3
"""从 --linear-traces 索引导出受限 RQ3 轨迹；不猜测初值和 CPU 实例。"""
import argparse
import json
from pathlib import Path

from percpu.model_interface import strict_json, validate_response
from percpu.trace_extraction import extract_trace


def main():
    """连接已验证离线不变量与实际访问轨迹，初值和实例关系由输入明确提供。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--response', type=Path, required=True)
    parser.add_argument('--index', type=Path, required=True)
    parser.add_argument('--contexts', type=Path, required=True)
    parser.add_argument('--initial', type=Path, required=True)
    parser.add_argument('--instance', choices=['SAME', 'UNKNOWN'], default='UNKNOWN')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--task-path', help='扫描器导出的 TASK 无环路径 ID')
    parser.add_argument('--irq-path', help='扫描器导出的 IRQ 无环路径 ID')
    args = parser.parse_args()
    request = strict_json(args.input.read_text())
    validation = validate_response(request, args.response.read_text())
    try:
        if not validation['accepted'] or len(validation['response'].get('invariants', [])) != 1:
            raise ValueError('exactly one validated invariant required')
        indexed = [json.loads(line) for line in (args.index/'events.jsonl').read_text().splitlines()]
        bound = [json.loads(line) for line in (args.contexts/'access_events.jsonl').read_text().splitlines()]
        trace = extract_trace(request, validation['response']['invariants'][0], indexed, bound,
                            strict_json(args.initial.read_text()), args.instance, args.task_path, args.irq_path)
    except ValueError as error:
        trace = dict(result='Unknown', reason=str(error), retain_candidate=True)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(trace, ensure_ascii=False, indent=2))
    return 0 if 'scope' in trace else 1


if __name__ == '__main__':
    raise SystemExit(main())
