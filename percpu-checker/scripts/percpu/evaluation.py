"""冻结覆盖样本与归因统计；分清候选 Unknown、函数覆盖和站点诊断的计数单位。"""
from collections import Counter, defaultdict
from datetime import datetime, timezone
import hashlib
import json
from pathlib import Path
import re

from percpu.replay import command_key, digest_file


def choose_cohort(commands, source, policy, project):
    """只按源码特征和固定哈希选样，不读取分析结果，按子系统轮转避免集中。"""
    source = source.resolve()
    excluded = set(policy['excluded_sources'])
    exclusions = {}
    for relative in policy['excluded_selection_files']:
        path = project / relative
        excluded.update(json.loads(path.read_text())['sources'])
        exclusions[relative] = digest_file(path)
    available = defaultdict(list)
    for command in commands:
        path = Path(command['file'])
        if not path.is_absolute():
            path = Path(command['directory']) / path
        try:
            relative = path.resolve().relative_to(source).as_posix()
        except ValueError:
            continue
        if path.suffix == '.c' and relative not in excluded and path.is_file():
            available[relative].append(command)
    texts = {name: (source / name).read_text(errors='replace') for name in available}
    selected = []
    used = set()
    pools = {}
    for stratum in policy['strata']:
        patterns = [re.compile(pattern) for pattern in stratum['patterns']]
        names = [name for name, text in texts.items() if all(pattern.search(text) for pattern in patterns)]
        pools[stratum['name']] = len(names)
        buckets = defaultdict(list)
        for name in names:
            if name not in used:
                buckets[name.split('/')[0]].append(name)

        def rank(name):
            """与编译数据库行序和绝对机器路径无关的稳定抽样键。"""
            return hashlib.sha256((policy['seed'] + '\n' + stratum['name'] + '\n' + name).encode()).hexdigest()

        for names_in_bucket in buckets.values():
            names_in_bucket.sort(key=rank)
        order = sorted(buckets, key=lambda name: rank(name))
        chosen = []
        while len(chosen) < policy['per_stratum'] and any(buckets.values()):
            for subsystem in order:
                if buckets[subsystem] and len(chosen) < policy['per_stratum']:
                    chosen.append(buckets[subsystem].pop(0))
        if len(chosen) != policy['per_stratum']:
            raise ValueError('INSUFFICIENT_DISTINCT_SAMPLES: ' + stratum['name'])
        for name in chosen:
            selected.append(dict(
                source=name,
                stratum=stratum['name'],
                source_sha256=digest_file(source / name),
                command_ids=sorted({command_key(command) for command in available[name]}),
            ))
            used.add(name)
    return dict(
        schema_version=1,
        frozen_at=datetime.now(timezone.utc).isoformat(),
        selection_scope=policy['selection_scope'],
        manual_truth_status='UNLABELED_NO_PRECISION_ESTIMATE',
        policy=policy,
        exclusion_file_hashes=exclusions,
        excluded_sources=sorted(excluded),
        pool_sizes=pools,
        samples=selected,
    )


def reason_module(reason):
    """建议定位模块，不把字符串归类当作已证明的根因。"""
    if any(word in reason for word in ('CALLEE', 'RECURSION', 'ARGUMENT', 'RETURN', 'CALL_', 'INDIRECT_OR_ASSEMBLY')):
        return 'M04 跨过程摘要'
    if any(word in reason for word in ('LOOP', 'PATH_', 'CFG', 'BUDGET')):
        return 'M03/M04 路径与有界摘要'
    if any(word in reason for word in ('CONTEXT', 'ENTRY', 'NESTING')):
        return 'M06/M08 同步与入口'
    if any(word in reason for word in ('HEAP', 'ALIAS', 'POINTER', 'ALLOCATION', 'INITIALIZATION')):
        return 'M03/M05 对象与内存'
    if any(word in reason for word in ('RCU', 'SRCU', 'CPUHP', 'LIFETIME')):
        return 'M10 生命周期'
    if any(word in reason for word in ('OFFLINE', 'SEMANTIC', 'SOURCE')):
        return 'M11 语义证据'
    return '待人工定位'


def summarize_coverage(indexed, report):
    """分别统计候选、相关函数和站点，提供具体调用者/被调者用于下一步定位。"""
    functions = {(event['function_id'], event['module_id']): event for event in indexed if event['kind'] == 'function'}
    relevant = set()
    fact_kinds = {'access', 'summary_access', 'rq1_candidate', 'lifetime_allocate', 'lifetime_free', 'lifetime_use'}
    for event in indexed:
        if event['kind'] in fact_kinds:
            relevant.add((event['function_id'], event['module_id']))
        if event['kind'] in ('entry_registration', 'cpuhp_registration', 'rcu_callback_registration'):
            target = event.get('entry_function_id', event.get('callback_id'))
            relevant.update(key for key in functions if key[0] == target)
    rows = defaultdict(lambda: dict(candidate_unknown=0, relevant_functions=set(), diagnostic_sites=set(), examples=[]))
    results = {}
    for kind, records in report['results'].items():
        results[kind] = dict(Counter(item['validation']['result'] for item in records))
        for ordinal, item in enumerate(records):
            validation = item['validation']
            if validation['result'] != 'Unknown':
                continue
            reasons = set(validation.get('blocking_reasons') or [validation.get('reason', 'UNSPECIFIED')])
            for reason in reasons:
                rows[reason]['candidate_unknown'] += 1
                if len(rows[reason]['examples']) < 5:
                    rows[reason]['examples'].append(dict(task=kind, record_index=ordinal, candidate_id=item.get('candidate_id', item.get('scenario', {}).get('candidate_id'))))
    for key, function in functions.items():
        if key not in relevant:
            continue
        trace = function.get('lifetime_trace', {})
        if trace.get('status') == 'UNKNOWN':
            rows[trace.get('reason', 'LIFETIME_TRACE_UNKNOWN')]['relevant_functions'].add(key)
        for path in trace.get('paths', [trace]):
            for step in path.get('steps', []):
                if step['kind'] != 'UNKNOWN':
                    continue
                reason = step.get('reason', 'UNKNOWN_STEP')
                rows[reason]['relevant_functions'].add(key)
    diagnostics = report['lifetime_diagnostics'] + report['context_diagnostics']
    for item in diagnostics:
        reason = item.get('reason', 'UNSPECIFIED')
        identity = json.dumps(item, sort_keys=True)
        rows[reason]['diagnostic_sites'].add(identity)
        key = (item.get('function_id'), item.get('module_id'))
        if key in relevant:
            rows[reason]['relevant_functions'].add(key)
        if len(rows[reason]['examples']) < 5:
            rows[reason]['examples'].append(item)
    ranking = []
    for reason, row in rows.items():
        ranking.append(dict(
            reason=reason,
            suggested_module=reason_module(reason),
            candidate_unknown=row['candidate_unknown'],
            relevant_functions=len(row['relevant_functions']),
            diagnostic_sites=len(row['diagnostic_sites']),
            examples=row['examples'],
        ))
    ranking.sort(key=lambda row: (-row['candidate_unknown'], -row['relevant_functions'], -row['diagnostic_sites'], row['reason']))
    return dict(
        results=results,
        functions=len(functions),
        directly_relevant_functions=len(relevant & functions.keys()),
        all_function_lifetime_status=dict(Counter(event.get('lifetime_trace', {}).get('status', 'NOT_EXPORTED') for event in functions.values())),
        relevant_function_lifetime_status=dict(Counter(event.get('lifetime_trace', {}).get('status', 'NOT_EXPORTED') for key, event in functions.items() if key in relevant)),
        unknown_ranking=ranking,
        count_units='candidate_unknown counts distinct report records per reason; relevant_functions counts direct fact/registration functions; diagnostic_sites counts unique diagnostic records; units must not be added',
        precision_recall='NOT_COMPUTED_WITHOUT_INDEPENDENT_GROUND_TRUTH',
    )


def coverage_index(path):
    """覆盖汇总只保留实际读取的身份和生命周期字段，不加载无关 IR/CFG 大树。"""
    from percpu.json_io import iter_json_lines

    result = []
    facts = {'access', 'summary_access', 'rq1_candidate', 'lifetime_allocate', 'lifetime_free', 'lifetime_use'}
    registrations = {'entry_registration', 'cpuhp_registration', 'rcu_callback_registration'}
    for event in iter_json_lines(path):
        kind = event['kind']
        if kind == 'function':
            result.append({key: event[key] for key in ('kind', 'function_id', 'module_id', 'lifetime_trace') if key in event})
        elif kind in facts:
            result.append({key: event[key] for key in ('kind', 'function_id', 'module_id')})
        elif kind in registrations:
            result.append({key: event[key] for key in ('kind', 'entry_function_id', 'callback_id') if key in event})
    return result
