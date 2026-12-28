#!/usr/bin/env python3
"""验证离线模型响应；可对已校验 Q3 候选执行有限轨迹 SMT。"""
import argparse
import json
from pathlib import Path

from percpu.model_interface import run_offline, strict_json
from percpu.interrupt_smt import verify_interrupt


def main():
    """验证指定离线响应并落盘原始证据，不自动升级为确认漏洞。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--input', type=Path, required=True)
    parser.add_argument('--response', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--trace', type=Path)
    parser.add_argument('--solver', type=Path, default=Path('build/percpu-smt'))
    args = parser.parse_args()
    validation = run_offline(args.input, args.response, args.output)
    if args.trace:
        trace = strict_json(args.trace.read_text())
        result = verify_interrupt(strict_json(args.input.read_text()), validation,
                                  trace, args.solver.resolve())
        (args.output / 'trace.json').write_text(json.dumps(trace, ensure_ascii=False, indent=2))
        (args.output / 'smt_result.json').write_text(json.dumps(
            result,
            ensure_ascii=False,
            indent=2
        ))
        if 'smtlib' in result:
            (args.output / 'constraints.smt2').write_text(result['smtlib'])
    print(json.dumps({key: value for key, value in validation.items() if key != 'response'},
                     ensure_ascii=False))
    return 0 if validation['accepted'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
