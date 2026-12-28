#!/usr/bin/env python3
"""核对显式分配代次、owner/clone 和带保护 fd 快照的离线记录。"""
import argparse
import json
from pathlib import Path

from percpu.model_interface import strict_json
from percpu.ownership_lifecycle import verify_ownership_trace
from percpu.replay import digest_file


def main():
    """输出有限记录关系，不把合成地址标签认证成真实运行时采集。"""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('model', 'config', 'scenarios', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    if args.output.exists():
        parser.error('output already exists')
    scenarios = strict_json(args.scenarios.read_text())
    if not isinstance(scenarios, list) or len(scenarios) > 32:
        parser.error('scenarios must be a list of at most 32 finite traces')
    model = strict_json(args.model.read_text())
    result = dict(scope='SUPPLIED_ALLOCATION_TRACE_RELATIONS_NOT_AUTHENTICATED_RUNTIME_CAPTURE',
                  results=[verify_ownership_trace(item, model, digest_file(args.config)) for item in scenarios])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2) + '\n')
    print(str(args.output))


if __name__ == '__main__':
    main()
