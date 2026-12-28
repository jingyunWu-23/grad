#!/usr/bin/env python3
"""编译目标计数常量或审计现有索引的局部加减路径，协议证据不足继续 Unknown。"""
import argparse
from pathlib import Path

from percpu.counter_masks import compile_masks, validate_masks
from percpu.counter_protocol import audit_counters
from percpu.json_io import atomic_json, iter_json_lines
from percpu.model_interface import strict_json
from percpu.replay import digest_file


def main():
    """公开可重复的代码入口，不依赖 results 中某次临时审计脚本。"""
    parser = argparse.ArgumentParser(description=__doc__)
    commands = parser.add_subparsers(dest='action', required=True)
    probe = commands.add_parser('probe')
    probe.add_argument('--database', type=Path, required=True)
    probe.add_argument('--config', type=Path, required=True)
    probe.add_argument('--output', type=Path, required=True)
    audit = commands.add_parser('audit')
    audit.add_argument('--index', type=Path, required=True)
    audit.add_argument('--source-root', type=Path, required=True)
    audit.add_argument('--config', type=Path, required=True)
    audit.add_argument('--masks', type=Path)
    audit.add_argument('--output', type=Path, required=True)
    audit.add_argument('--budget', type=int, default=4096)
    args = parser.parse_args()
    if args.action == 'probe':
        compile_masks(args.database, args.config, args.output)
        print('PASS: target constants compiled; probe not executed')
        return
    if args.budget < 1:
        parser.error('--budget must be positive')
    if args.output.exists():
        parser.error('output already exists; use a new evidence path')
    path = args.index / 'events.jsonl'
    digest = digest_file(path)
    report = audit_counters(list(iter_json_lines(path)), args.source_root, args.config, budget=args.budget)
    report['input_index_sha256'] = digest
    if args.masks:
        report['mask_validation'] = validate_masks(strict_json(args.masks.read_text()), args.config)
    if digest_file(path) != digest:
        raise ValueError('COUNTER_INDEX_CHANGED_DURING_AUDIT')
    atomic_json(args.output, report)
    print('Saved local counter audit; complete protocol remains Unknown')


if __name__ == '__main__':
    main()
