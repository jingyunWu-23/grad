#!/usr/bin/env python3
"""为真实基线中的缺失直接调用生成带来源证据的依赖补编译计划。"""
import argparse
import json
from pathlib import Path

from percpu.dependencies import dependency_plan
from percpu.replay import digest_file, load_commands


def main():
    """只输出可审计计划，不把源码名称匹配当作生命周期证明。"""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('index', 'database', 'source', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--limit', type=int, default=4)
    args = parser.parse_args()
    events = [json.loads(line) for line in (args.index / 'events.jsonl').read_text().splitlines()]
    plan = dependency_plan(events, load_commands(args.database), args.source, args.limit)
    plan.update(index_sha256=digest_file(args.index / 'events.jsonl'), database_sha256=digest_file(args.database))
    if args.output.exists():
        raise ValueError('DEPENDENCY_PLAN_ALREADY_EXISTS')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(plan, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(dict(missing_instances=plan['expanded_missing_call_instances'], sources=[item['source'] for item in plan['sources']]), ensure_ascii=False))


if __name__ == '__main__':
    main()
