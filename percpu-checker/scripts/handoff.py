#!/usr/bin/env python3
"""公开校验源绑定 IDR/工作字段交接记录，保留全部未知边界。"""
import argparse
import json
from pathlib import Path

from percpu.idr_status import verify_status_trace
from percpu.handoff_lifecycle import verify_handoff_trace
from percpu.model_interface import strict_json
from percpu.replay import digest_file


def main():
    """只接受有限离线记录，完整性和运行时真实性不能由样例标签替代。"""
    parser = argparse.ArgumentParser()
    for name in ('model', 'config', 'scenarios', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--status-routing', action='store_true', help='核对状态 ID 发布与路由')
    args = parser.parse_args()
    if args.output.exists():
        parser.error('output already exists')
    model = strict_json(args.model.read_text())
    scenarios = strict_json(args.scenarios.read_text())
    if not isinstance(scenarios, list) or len(scenarios) > 32:
        parser.error('at most 32 scenarios required')
    verifier = verify_status_trace if args.status_routing else verify_handoff_trace
    output = dict(scope='SUPPLIED_COMPLETE_HANDOFF_RECORDS_NOT_AUTHENTICATED_RUNTIME_CAPTURE',
                  results=[verifier(scenario, model, digest_file(args.config)) for scenario in scenarios])
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(output, ensure_ascii=False, indent=2) + '\n')
    print(str(args.output))


if __name__ == '__main__':
    main()
