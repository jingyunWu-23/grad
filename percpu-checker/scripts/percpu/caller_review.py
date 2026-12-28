"""将有哈希绑定的人工静态复核接到逐候选调用者补证，保留原始 Unknown。"""
import json
from pathlib import Path

from percpu.identity import make_id
from percpu.replay import digest_file


def review_callers(graph_path, report_path, contracts_path):
    """校验编译产物、配置、源码窗口和实际图边，不以复核文字自动认证全局安全。"""
    graph = json.loads(Path(graph_path).read_text())
    report = json.loads(Path(report_path).read_text())
    contracts = json.loads(Path(contracts_path).read_text())
    if graph.get('model') != 'REVERSE_CALLER_INDEX_V1' or contracts.get('scope') != 'REVIEWED_STATIC_CALLER_CONTRACTS_V1':
        raise ValueError('caller review scope mismatch')
    if graph.get('config_sha256') != report.get('target_config_sha256') or contracts.get('config_sha256') != graph.get('config_sha256'):
        raise ValueError('caller review config mismatch')
    if not graph.get('config_sha256'):
        raise ValueError('caller review config missing')
    if digest_file(graph['execution_path']) != graph['execution_sha256']:
        raise ValueError('caller execution changed')
    original_index = (Path(report_path).resolve().parent / report['input_index'] / 'events.jsonl').resolve()
    if digest_file(original_index) != report['input_index_sha256']:
        raise ValueError('original candidate index changed')
    original_modules = [row for row in map(json.loads, original_index.read_text().splitlines()) if row['kind'] == 'module']
    for original in original_modules:
        matches = [module for module in graph['modules'] if str(Path(module['source']).resolve()) == str(Path(original['source']).resolve()) and module['ir_sha256'] == digest_file(original['module'])]
        if not matches:
            raise ValueError('original candidate IR not in caller graph')
    for module in graph['modules']:
        for name in ('source', 'ir', 'index'):
            if digest_file(module[name]) != module[name + '_sha256']:
                raise ValueError('caller module changed: ' + name)
    if contracts.get('graph_sha256') != digest_file(graph_path) or contracts.get('report_sha256') != digest_file(report_path):
        raise ValueError('caller review input mismatch')
    functions = {item['node_id']: item for item in graph['functions']}
    edges = {item['edge_id']: item for item in graph['edges']}
    checked = []
    ids = set()
    for contract in contracts['contracts']:
        if contract['id'] in ids or not contract.get('windows') or not contract.get('remaining_unknowns'):
            raise ValueError('caller contract missing evidence or boundary')
        ids.add(contract['id'])
        for window in contract['windows']:
            path = Path(window['source'])
            lines = path.read_text().splitlines()
            if digest_file(path) != window['source_sha256'] or window['start'] <= 0 or window['end'] < window['start'] or window['end'] > len(lines):
                raise ValueError('caller contract source changed')
            if '\n'.join(lines[window['start'] - 1:window['end']]) != window['text']:
                raise ValueError('caller contract source window mismatch')
        for node in contract.get('node_ids', []):
            if node not in functions:
                raise ValueError('caller contract function not in graph')
        for edge in contract.get('edge_ids', []):
            if edge not in edges:
                raise ValueError('caller contract edge not in graph')
        checked.append(dict(contract, validation='SOURCE_AND_GRAPH_REFERENCES_VALID',
                            interpretation='REVIEWED_CONDITIONAL_STATIC_FACT_NOT_AUTOMATED_CONTEXT_OR_GLOBAL_PROOF'))
    candidates = []
    for rule, rows in report['results'].items():
        for row in rows:
            target_names = [row.get('static', {}).get('function')] if rule == 'RQ1' else ['arch_freq_get_on_cpu', 'arch_scale_freq_tick'] if rule == 'RQ3' else []
            relevant = [contract for contract in checked if set(contract['applies_to']) & set(target_names)]
            inventories = [target for target in graph['targets'] if target['function'] in target_names]
            candidates.append(dict(candidate_id=row['candidate_id'], rule=rule, verdict='Unknown', retain_candidate=True,
                original_validation=row.get('validation'), original_resolved_subobligations=row.get('resolved_subobligations', []),
                caller_inventory=[dict(function=target['function'], direct_call_sites=len(target.get('direct_callers', [])),
                                       callback_call_sites=len(target.get('callback_callers', [])), route_examples=len(target['paths']),
                                       truncated=target.get('truncated', True)) for target in inventories],
                reviewed_contract_ids=[contract['id'] for contract in relevant],
                resolved_subobligations=[dict(question='PREVIOUSLY_UNSCANNED_CALLER_AND_CALLBACK_INVENTORY', result='SUPPLEMENTED_FOR_SELECTED_COMPILED_UNITS',
                                              global_safety_proven=False)] if inventories else [],
                remaining_unknowns=sorted(set(graph['boundaries'] + [gap for contract in relevant for gap in contract['remaining_unknowns']]))))
    result = dict(schema_version=1, scope='CALLER_EVIDENCE_SUPPLEMENT_NO_GLOBAL_VERDICT_CHANGE',
        graph=str(Path(graph_path).resolve()), graph_sha256=digest_file(graph_path),
        original_report=str(Path(report_path).resolve()), original_report_sha256=digest_file(report_path),
        contracts_sha256=digest_file(contracts_path), config_sha256=graph['config_sha256'],
        contracts=checked, candidates=candidates, graph_gaps=graph['gaps'],
        formal_experiments=False, runtime_reproduction_required=False, global_safety_proven=False)
    result['review_id'] = make_id('CALLER_EVIDENCE_REVIEW', result)
    return result
