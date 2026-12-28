#!/usr/bin/env python3
"""为入口绑定后的 RQ3 组合导出离线模型请求。"""
import argparse
import json
from pathlib import Path
import sqlite3

from percpu.model_interface import schema_validate
from percpu.review_requests import prepare_request


def main():
    """从索引和入口绑定结果准备离线复核请求，保存缺失字段或源码诊断。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--index', type=Path, required=True)
    parser.add_argument('--contexts', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    with sqlite3.connect(args.index / 'index.sqlite') as database:
        entities = {
            key: json.loads(value) for key,
            value in database.execute('SELECT id,payload FROM entities')
        }
    events = [json.loads(line) for line in (args.contexts / 'access_events.jsonl').read_text().splitlines()]
    by_id = {event['access_event_id']: event for event in events}
    pairs = [json.loads(line) for line in (args.contexts / 'pairs.jsonl').read_text().splitlines()]
    args.output.mkdir(parents=True, exist_ok=True)
    diagnostics = []
    for pair in pairs:
        if pair['nesting'] == 'BLOCKED_BY_LOCAL_IRQ':
            continue
        task, irq = by_id[pair['task_event_id']], by_id[pair['irq_event_id']]
        # 用同一路径/入口中资源的全部相关字段扩展共享字段初筛结果。
        selected = [event for event in events if event['resource_id'] == pair['resource_id'] and
                    (event['entry_id'], event['call_path_id']) in
                    (
                        (task['entry_id'], task['call_path_id']),
                        (irq['entry_id'], irq['call_path_id'])
                    )]
        try:
            request = prepare_request(selected, entities, pair['resource_id'],
                                      'percpu_interrupt_invariant_analysis',
                                      {
                                          'migration_interval':'NOT_APPLICABLE',
                                          'nesting':pair['nesting']
                                      })
            schema_validate(request, 'q3_invariant', 'input')
        except ValueError as error:
            diagnostics.append({'pair_id':pair['pair_id'], 'status':'Unknown', 'reason':str(error)})
            continue
        destination = args.output / pair['pair_id']
        destination.mkdir(exist_ok=True)
        (destination / 'input.json').write_text(json.dumps(request, ensure_ascii=False, indent=2))
    (args.output / 'diagnostics.json').write_text(json.dumps(
        diagnostics,
        ensure_ascii=False,
        indent=2
    ))


if __name__ == '__main__':
    main()
