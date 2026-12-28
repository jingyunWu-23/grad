"""批量验证全部已导出无环路径；未知路径不允许汇总为 UNSAT。"""
from percpu.trace_extraction import extract_path_traces
from percpu.interrupt_smt import verify_interrupt
from percpu.joint_interrupt import joint_interrupt_records
from percpu.model_interface import validate_response
import json


def review_single_invariant(request, validation, indexed, bound, initial, instance_relation, solver, executions=None):
    """验证全部已导出路径对，只有每条路径均排除时才汇总为有限 UNSAT。"""
    try:
        if not validation.get('accepted') or len(validation['response'].get('invariants', [])) != 1:
            raise ValueError('exactly one validated invariant required')
        records = extract_path_traces(request, validation['response']['invariants'][0], indexed,
                                      bound, initial, instance_relation)
    except ValueError as error:
        records = [dict(result=dict(
            result='Unknown',
            reason=str(error),
            verdict='Unknown',
            retain_candidate=True
        ))]
    if (validation.get('accepted') and not any('trace' in record for record in records) and
            any(event['kind'] == 'function' and event.get('pointer_flow', {}).get('execution_paths') for event in indexed)):
        try:
            records = joint_interrupt_records(request, validation, indexed, bound, initial, instance_relation, solver, executions=executions)
        except (ValueError, KeyError) as error:
            records = [dict(result=dict(result='Unknown', verdict='Unknown', retain_candidate=True, reason=str(error)))]
    for record in records:
        if 'trace' in record:
            record['result'] = verify_interrupt(request, validation, record['trace'], solver)
    statuses = [record['result']['result'] for record in records]
    status = 'SAT' if 'SAT' in statuses else 'UNSAT' if statuses and all(s == 'UNSAT' for s in statuses) else 'Unknown'
    return records, dict(result=status, verdict='Unknown', retain_candidate=status != 'UNSAT',
                         paths=len(records), sat=statuses.count('SAT'), unsat=statuses.count('UNSAT'),
                         unknown=statuses.count('Unknown'),
                         interpretation='finite model candidate' if status == 'SAT' else
                         'excluded within all exported finite paths' if status == 'UNSAT' else 'incomplete path or value coverage')


def review_paths(request, validation, indexed, bound, initial, instance_relation, solver, executions=None):
    """逐条验证所有不变量；只有全部原始候选均被有限排除时才汇总 UNSAT。"""
    response = validation.get('response')
    if not isinstance(response, dict):
        return review_single_invariant(request, validation, indexed, bound, initial, instance_relation, solver, executions)
    checked = validate_response(request, json.dumps(response))
    entries = validation.get('invariant_results') or checked.get('invariant_results')
    if entries is None:
        return review_single_invariant(request, checked, indexed, bound, initial, instance_relation, solver, executions)
    records = []
    summaries = []
    for item in entries:
        single = item['validation']
        if single.get('accepted'):
            # 每条重新校验，不能只信调用者传入的 accepted 标记。
            single = validate_response(request, json.dumps(single['response']))
            fields = set(single.get('response', {}).get('invariants', [{}])[0].get('related_field_ids', []))
            values = {field: value for field, value in initial.items() if field in fields} if isinstance(initial, dict) and set(initial) <= set(request['allowed_entities']['field_ids']) else initial
            paths, summary = review_single_invariant(request, single, indexed, bound, values, instance_relation, solver, executions)
        else:
            result = dict(result='Unknown', reason=single.get('code', 'INVARIANT_NOT_VALIDATED'),
                          detail=single.get('reason'), verdict='Unknown', retain_candidate=True)
            paths = [dict(result=result)]
            summary = dict(result='Unknown', verdict='Unknown', retain_candidate=True, paths=1, sat=0, unsat=0, unknown=1)
        identity = {key: item[key] for key in ('invariant_index', 'invariant_id')}
        records.extend(dict(path, **identity) for path in paths)
        summaries.append(dict(summary, **identity))
    statuses = [summary['result'] for summary in summaries]
    status = 'SAT' if 'SAT' in statuses else 'UNSAT' if statuses and all(value == 'UNSAT' for value in statuses) else 'Unknown'
    return records, dict(result=status, verdict='Unknown', retain_candidate=status != 'UNSAT',
                         invariants=summaries, paths=len(records), sat=sum(item['sat'] for item in summaries),
                         unsat=sum(item['unsat'] for item in summaries), unknown=sum(item['unknown'] for item in summaries),
                         interpretation='finite model candidate' if status == 'SAT' else
                         'all invariants excluded within all exported finite paths' if status == 'UNSAT' else
                         'at least one invariant rejected or has incomplete evidence')
