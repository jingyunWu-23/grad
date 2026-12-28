#!/usr/bin/env python3
"""生成受审阅 skb 契约，或验证显式离线队列/引用事件列表。"""
import argparse
import json
from pathlib import Path

from percpu.model_interface import strict_json
from percpu.replay import digest_file
from percpu.skb_protocol import create_model, verify_protocol
from percpu.queue_bindings import verify_queue_bound_protocol
from percpu.event_order import verify_event_order


def main():
    """结果写入独立文件，验证有限协议不推导 TASK/HARDIRQ 或真实可达性。"""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='command', required=True)
    model = commands.add_parser('model')
    for name in ('source', 'config', 'probe-source', 'ir', 'raw', 'output'):
        model.add_argument('--' + name, type=Path, required=True)
    verify = commands.add_parser('verify')
    for name in ('model', 'config', 'scenarios', 'output'):
        verify.add_argument('--' + name, type=Path, required=True)
    verify.add_argument('--queue-evidence', type=Path, help='实际索引导出的条件队列地址候选，不代替运行时实例相等证明')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('output already exists')
    if args.command == 'model':
        result = create_model(args.source, args.config, args.probe_source, args.ir, args.raw)
    else:
        scenarios = strict_json(args.scenarios.read_text())
        if not isinstance(scenarios, list) or len(scenarios) > 32:
            parser.error('scenarios must be a list of at most 32 explicit protocols')
        contract = strict_json(args.model.read_text())
        evidence = strict_json(args.queue_evidence.read_text()) if args.queue_evidence else None
        results = []
        for item in scenarios:
            if isinstance(item, dict) and 'event_order' in item:
                checked = verify_event_order(item, contract, digest_file(args.config), evidence)
            elif isinstance(item, dict) and 'queue_instance_bindings' in item:
                checked = verify_queue_bound_protocol(item, contract, digest_file(args.config), evidence or {})
            else:
                checked = verify_protocol(item, contract, digest_file(args.config))
            results.append(checked)
        result = dict(scope='EXPLICIT_OFFLINE_PROTOCOL_RESULTS_NOT_AUTOMATIC_KERNEL_INSTANCE_BINDINGS', results=results)
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(str(args.output))


if __name__ == '__main__':
    main()
