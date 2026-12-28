#!/usr/bin/env python3
"""对带 ID 的生命周期事件建立候选并验证偏序。"""
import argparse
import json
from pathlib import Path

from percpu.deferred_rcu import callback_entries
from percpu.lifetime import collect_candidates, verify_lifetime
from percpu.lifetime_epochs import scenarios_for_candidates, verify_epoch_scenario
from percpu.lifetime_discovery import discover_lifetimes


def main():
    """从事件及显式场景运行有限生命周期验证，分开记录候选与 Unknown。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--events', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--solver', type=Path, default=Path('build/percpu-smt'))
    parser.add_argument('--finite-entries', action='store_true', help='为句柄候选验证显式初始化假设下的有限入口实例')
    parser.add_argument('--discover', action='store_true', help='自动连接全局/堆字段并验证有限 MayAlias 候选；覆盖缺口保持 Unknown')
    parser.add_argument('--scenarios', type=Path, help='人工有限入口实例及顺序 JSON 数组；不推断真实入口时序')
    parser.add_argument('--cpuhp-model', type=Path, help='从目标内核编译取得的固定 CPUHP 状态与源码快照')
    args = parser.parse_args()
    events = [json.loads(line) for line in args.events.read_text().splitlines()]
    args.output.mkdir(parents=True, exist_ok=True)
    records = []
    candidates = collect_candidates(events)
    for candidate in candidates:
        records.append(dict(
            candidate=candidate,
            validation=verify_lifetime(candidate, args.solver.resolve())
        ))
    (args.output/'candidates.jsonl').write_text(''.join(json.dumps(
        r,
        ensure_ascii=False
    )+'\n' for r in records))
    entries = callback_entries(events)
    (args.output/'deferred_entries.json').write_text(json.dumps(
        entries,
        ensure_ascii=False,
        indent=2
    ))
    summary = {'candidates':len(records), 'deferred_entry_candidates':len(entries)}
    if args.discover:
        discovery = discover_lifetimes(events)
        discovered = []
        catalog = json.loads(args.cpuhp_model.read_text()) if args.cpuhp_model else None
        for scenario in discovery['scenarios']:
            discovered.append(dict(
                scenario=scenario,
                validation=verify_epoch_scenario(events, scenario, args.solver.resolve(), catalog),
            ))
        (args.output / 'symbolic_discovery.json').write_text(json.dumps(discovery, ensure_ascii=False, indent=2))
        (args.output / 'symbolic_results.jsonl').write_text(''.join(json.dumps(record, ensure_ascii=False) + '\n' for record in discovered))
        summary['symbolic_candidates'] = len(discovery['candidates'])
        summary['symbolic_diagnostics'] = len(discovery['diagnostics'])
        summary['symbolic_results'] = {status: sum(record['validation']['result'] == status for record in discovered) for status in ('SAT', 'UNSAT', 'Unknown')}
    if args.finite_entries or args.scenarios:
        cpuhp_model = json.loads(args.cpuhp_model.read_text()) if args.cpuhp_model else None
        scenarios = json.loads(args.scenarios.read_text()) if args.scenarios else scenarios_for_candidates(
            events,
            candidates,
            cpuhp_model
        )
        if not isinstance(scenarios, list):
            raise ValueError('scenarios must be a JSON array')
        epoch_records = []
        for index, scenario in enumerate(scenarios):
            result = verify_epoch_scenario(events, scenario, args.solver.resolve(), cpuhp_model)
            epoch_records.append(dict(scenario=scenario, validation=result))
            if 'smtlib' in result:
                (args.output / f'epoch-{index:03}.smt2').write_text(result['smtlib'])
        (args.output/'epoch_scenarios.json').write_text(json.dumps(
            scenarios,
            ensure_ascii=False,
            indent=2
        ))
        (args.output/'epoch_results.jsonl').write_text(''.join(json.dumps(
            r,
            ensure_ascii=False
        )+'\n' for r in epoch_records))
        summary['finite_scenarios'] = len(epoch_records)
        summary['finite_results'] = {status:sum(r['validation']['result'] == status for r in epoch_records)
                                     for status in ('SAT', 'UNSAT', 'Unknown')}
    print(json.dumps(summary))


if __name__ == '__main__':
    main()
