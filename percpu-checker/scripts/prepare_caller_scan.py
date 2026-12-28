#!/usr/bin/env python3
"""根据目标函数和分派补充单元准备轻量反向调用扫描，保留源码候选与预算。"""
import argparse
import json
from pathlib import Path

from percpu.caller_sources import plan_caller_sources
from percpu.replay import digest_file, load_commands


def main():
    """输出新计划目录，不将 grep 命中或被包含 C 文件当作真实调用。"""
    parser = argparse.ArgumentParser()
    for name in ('database', 'source-root', 'targets', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--extra', action='append', default=[])
    parser.add_argument('--limit', type=int, default=128)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('new output required')
    plan = plan_caller_sources(load_commands(args.database), args.source_root,
                               json.loads(args.targets.read_text()), args.extra, args.limit)
    plan['database_sha256'] = digest_file(args.database)
    args.output.mkdir(parents=True)
    (args.output / 'compile_commands.json').write_text(json.dumps(plan['selected_commands'], ensure_ascii=False, indent=2) + '\n')
    (args.output / 'plan.json').write_text(json.dumps(plan, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(dict(selected=len(plan['selected_commands']), references=len(plan['references']), pending=len(plan['pending_commands']))))


if __name__ == '__main__':
    main()
