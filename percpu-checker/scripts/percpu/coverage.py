"""汇总扫描和上下文分析已记录的覆盖缺口。"""
from collections import Counter
import json

from percpu.identity import make_id


def input_coverage(manifest, records, execution):
    """以实际清单确认已执行的命令，用账本补充未执行输入。"""
    gaps = []
    counts = Counter()
    by_id = {}
    for record in records:
        status = 'SCANNED'
        if record.get('compile_returncode') not in (0, None):
            status = 'COMPILE_FAILED'
        elif record.get('source_unchanged') is False:
            status = 'INPUT_CHANGED_DURING_REPLAY'
        elif record.get('scan_returncode') != 0:
            status = 'SCAN_FAILED'
        counts[status] += 1
        by_id[record.get('command_id')] = status
        if status != 'SCANNED':
            gaps.append(dict(reason=status, source=record['source'],
                             command_id=record.get('command_id')))

    path = manifest.with_name('input-ledger.json')
    ledger = json.loads(path.read_text()) if path.is_file() else None
    ledger_bound = not (not ledger or not execution or
            ledger['execution_id'] != execution.get('execution_id') or
            ledger['database_sha256'] != execution.get('database_sha256') or
            any(record.get('execution_id') != ledger['execution_id'] for record in records))
    if not ledger_bound:
        gaps.append(dict(reason='INPUT_LEDGER_UNAVAILABLE_OR_UNBOUND'))
    else:
        for item in ledger['inputs']:
            status = item['status']
            if status in ('DUPLICATE', 'UNSUPPORTED_SOURCE', 'EXCLUDED_BY_LIMIT'):
                counts[status] += 1
            elif item['command_id'] not in by_id:
                status = 'PLANNED_WITHOUT_MANIFEST_RESULT'
                counts[status] += 1
            if status in ('UNSUPPORTED_SOURCE', 'EXCLUDED_BY_LIMIT', 'PLANNED_WITHOUT_MANIFEST_RESULT'):
                gaps.append(dict(item, reason=status))
    inventory = None
    if ledger_bound and ledger.get('reference_inventory') == execution.get('reference_inventory'):
        inventory = ledger.get('reference_inventory')
        if inventory:
            gaps.extend(dict(item, reason='MISSING_FROM_SUPPLIED_DATABASE') for item in inventory['missing_commands'])
            gaps.extend(dict(reason='COMMAND_OUTSIDE_REFERENCE_DATABASE', command_id=key)
                        for key in inventory['unexpected_command_ids'])
    gaps.append(dict(reason='DATABASE_COMPLETENESS_UNVERIFIED'))
    return dict(scope='SUPPLIED_COMPILATION_DATABASE', counts=dict(counts), gaps=gaps,
                reference_inventory=inventory)


def coverage_report(run, diagnostics, resource_graph=None, slices=None, paths=None):
    """独立于候选保存输入和上下文缺口，明确尚未接入的维度。"""
    inputs = run.get('input_coverage') or dict(
        scope='UNKNOWN', counts={}, gaps=[dict(reason='INDEX_INPUT_COVERAGE_UNAVAILABLE')])
    groups = (
        ('input', inputs['gaps']),
        ('context', [item for item in diagnostics if item['kind'] == 'context_unknown']),
    )
    if resource_graph is not None:
        if resource_graph['analysis_run_id'] != run['analysis_run_id']:
            raise ValueError('resource graph analysis run mismatch')
        groups += (('resource_propagation', resource_graph['gaps']),)
    if slices is not None:
        if slices['analysis_run_id'] != run['analysis_run_id']:
            raise ValueError('slice coverage analysis run mismatch')
        groups += (('source_mapping', slices['gaps']),)
    if paths is not None:
        groups += (('path_verification', paths),)
    gaps = {}
    for dimension, items in groups:
        for item in items:
            gap_id = make_id('COVERAGE_GAP', run['analysis_run_id'], dimension, item)
            gaps[gap_id] = dict(item, dimension=dimension, gap_id=gap_id)
    return dict(schema_version=1, analysis_run_id=run['analysis_run_id'],
                input_scope=inputs['scope'], input_counts=inputs['counts'],
                coverage_status='INCOMPLETE',
                dimensions_not_yet_reported=(['resource_propagation'] if resource_graph is None else []) +
                (['path_verification'] if paths is None else []) + (['source_mapping'] if slices is None else []),
                gaps=list(gaps.values()))
