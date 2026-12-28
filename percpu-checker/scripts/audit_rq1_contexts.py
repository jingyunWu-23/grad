#!/usr/bin/env python3
"""对同源码/配置/编译数据库的 RQ1 覆盖做逐项对照，不复用跨运行生产 ID。"""
import argparse
from collections import Counter, defaultdict
import json
from pathlib import Path


COORDINATES = (
    'source', 'function', 'block_index', 'instruction_index',
    'callee', 'callee_block_index', 'callee_instruction_index',
    'symbol', 'byte_offset', 'access_bytes', 'operation',
    'acquire_function', 'acquire_block_index', 'acquire_instruction_index',
    'cpu_selector', 'cpu_constant_unsigned', 'cpu_operand', 'cpu_operand_function',
)


def audit(before, after, old_cohort, new_cohort):
    """坐标只用于冻结输入的覆盖比较；输入漂移或一对多匹配不能算补齐。"""
    for key in ('config_sha256', 'database_sha256'):
        if old_cohort[key] != new_cohort[key]:
            raise ValueError('RQ1_AUDIT_INPUT_BASELINE_CHANGED: ' + key)
    old_sources = {item['source']: item['source_sha256'] for item in old_cohort['samples']}
    new_sources = {item['source']: item['source_sha256'] for item in new_cohort['samples']}
    if any(new_sources.get(name) != digest for name, digest in old_sources.items()):
        raise ValueError('RQ1_AUDIT_SOURCE_CHANGED_OR_MISSING')

    def key(record):
        """调用点、实际被调位置和获取链共同区分旧报告中的 ID 碰撞。"""
        return tuple(record['static'].get(name) for name in COORDINATES)

    current = defaultdict(list)
    for record in after['results']['RQ1']:
        current[key(record)].append(record)
    originals = [record for record in before['results']['RQ1'] if record['validation'].get('reason') == 'ACQUIRE_USE_CONTEXT_NOT_BOUND']
    rows = []
    for original in originals:
        matches = current[key(original)]
        record = matches[0] if len(matches) == 1 else None
        evidence = record.get('context_evidence', {}) if record else {}
        rows.append(dict(
            original_candidate_id=original['candidate_id'],
            current_candidate_id=record['candidate_id'] if record else None,
            source=original['static']['source'],
            function=original['static']['function'],
            comparison_coordinates=dict(zip(COORDINATES, key(original))),
            matching_records=len(matches),
            context_status=evidence.get('status', 'UNMATCHED_OR_AMBIGUOUS'),
            execution_contexts=evidence.get('execution_contexts', []),
            execution_phases=evidence.get('execution_phases', []),
            entry_paths=evidence.get('paths', []),
            validation=record['validation'] if record else dict(result='Unknown', reason='RQ1_AUDIT_MATCH_UNAVAILABLE_OR_AMBIGUOUS'),
        ))
    unbound = Counter(row['function'] for row in rows if row['context_status'] != 'BOUND_FOR_LISTED_ENTRY_PATHS')
    return dict(
        scope='FROZEN_INPUT_COMPARISON_ONLY_NOT_CROSS_VERSION_ID_MAPPING',
        original_records=len(rows),
        original_unique_legacy_ids=len({row['original_candidate_id'] for row in rows}),
        matched_records=sum(row['matching_records'] == 1 for row in rows),
        context_bound=sum(row['context_status'] == 'BOUND_FOR_LISTED_ENTRY_PATHS' for row in rows),
        context_phase_bound=sum(row['context_status'] == 'BOUND_PHASE_WITH_UNKNOWN_CONTEXT' for row in rows),
        without_entry_or_phase=sum(row['context_status'] == 'UNBOUND' for row in rows),
        still_unbound=sum(row['context_status'] != 'BOUND_FOR_LISTED_ENTRY_PATHS' for row in rows),
        outcomes=dict(Counter(row['validation'].get('reason', row['validation']['result']) for row in rows)),
        contexts=dict(Counter('+'.join(row['execution_contexts']) or 'UNKNOWN' for row in rows)),
        unbound_functions=dict(unbound.most_common()),
        interpretation='binding applies to listed source-bound roots/registration paths; not complete caller coverage, migration proof or semantic verdict',
        records=rows,
    )


def main():
    """保存完整旧新记录对应关系，不能只用 Unknown 总数下降代表改善。"""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('before', 'after', 'old-cohort', 'new-cohort', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    args = parser.parse_args()
    report = audit(*[json.loads(path.read_text()) for path in (args.before, args.after, args.old_cohort, args.new_cohort)])
    if args.output.exists():
        raise ValueError('RQ1_CONTEXT_AUDIT_ALREADY_EXISTS')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(report, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps({key: report[key] for key in ('original_records', 'matched_records', 'context_bound', 'still_unbound', 'outcomes', 'contexts', 'unbound_functions')}, ensure_ascii=False))


if __name__ == '__main__':
    main()
