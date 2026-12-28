"""核对一次模块分析的图、摘要、切片、覆盖及求解记录能否按同一输入追溯。"""
import json
from pathlib import Path

from percpu.identity import make_id
from percpu.resource_graph import resource_graph_version
from percpu.replay import digest_file


def verify_module_delivery(directory):
    """只认证产物内部一致性，不将合成测试、候选或有限模型结果计为真实漏洞。"""
    directory = Path(directory).resolve()
    files = {}

    def read(relative):
        """核对实际文件内容，文件缺失不能默认为通过。"""
        path = directory / relative
        value = json.loads(path.read_text())
        files[relative] = digest_file(path)
        return value

    report = read('report.json')
    graph = read('resource-graph.json')
    summaries = read('function-summaries.json')
    slices = read('slices/index.json')
    coverage = read('coverage.json')
    proofs = read('proof-obligations.json')
    joint = None
    joint_file = report.get('analysis_evidence', {}).get('joint_executions_file')
    if joint_file:
        if joint_file != 'joint-executions.json':
            raise ValueError('delivery unexpected joint execution path')
        joint = read(joint_file)
    index = Path(report['input_index'])
    if not index.is_absolute():
        index = directory / index
    run = json.loads((index / 'run.json').read_text())
    input_hash = digest_file(index / 'events.jsonl')
    artifacts = (report, graph, summaries, slices, coverage, proofs) + ((joint,) if joint is not None else ())
    for value in artifacts:
        if value['analysis_run_id'] != run['analysis_run_id']:
            raise ValueError('delivery analysis run mismatch')
    for value in artifacts:
        if value['input_index_sha256'] != input_hash:
            raise ValueError('delivery input index hash mismatch')
    if report['target_config_sha256'] != run['config_hash']:
        raise ValueError('delivery target config mismatch')

    def unique(rows, field, label):
        """拒绝用字典覆盖重复实体后继续报告一致，保留原始计数含义。"""
        result = {}
        for item in rows:
            key = item[field]
            if key in result:
                raise ValueError('delivery duplicate ' + label)
            result[key] = item
        return result

    joint_paths = {} if joint is None else unique([path for root in joint['roots'] for path in root['paths']], 'path_id', 'joint path')
    nodes = set(unique(graph['nodes'], 'id', 'graph node'))
    unique(graph['edges'], 'id', 'graph edge')
    if any(edge['source'] not in nodes or edge['target'] not in nodes for edge in graph['edges']):
        raise ValueError('delivery dangling graph edge')
    for edge in graph['edges']:
        evidence = edge['evidence']
        if evidence.get('joint_path_id'):
            path = joint_paths.get(evidence['joint_path_id'])
            if path is None or not path['complete']:
                raise ValueError('delivery joint graph witness missing')
            events = [event for event in path['events'] if event.get('instance_site_id') == evidence.get('instance_site_id')]
            if len(events) != 1 or any(evidence.get(key) != value for key, value in events[0].items()):
                raise ValueError('delivery joint graph event mismatch')
    if slices['resource_graph_version'] != resource_graph_version(graph):
        raise ValueError('delivery resource graph version mismatch')
    summary_versions = unique(summaries['summaries'], 'summary_version', 'summary version')
    versions = set(summary_versions)
    summary_bodies = {}
    for item in summaries['summaries']:
        key = item['function_id'], item['module_id']
        if key in summary_bodies:
            raise ValueError('delivery duplicate summary body')
        summary_bodies[key] = item
    for summary in summaries['summaries']:
        if summary.get('base_summary_version'):
            if summary['summary_version'] != make_id('SUMMARY_WITH_SYNC_TRANSFERS', summary['base_summary_version'], summary['sync_transfers']):
                raise ValueError('delivery sync summary content version mismatch')
        for transfer in summary.get('sync_transfers', []):
            path = joint_paths.get(transfer['joint_path_id'])
            if path is None or not path['complete']:
                raise ValueError('delivery sync transfer joint path missing')
            calls = [call for call in path['calls'] if call['site'] == transfer['call_site_id'] and
                     call['callee_id'] == summary['function_id'] and call['module_id'] == summary['module_id'] and
                     call['call_sites'] == transfer['call_sites']]
            if len(calls) != 1 or any(calls[0][key] != transfer[key] for key in ('entry_sync', 'exit_sync', 'argument_bindings')):
                raise ValueError('delivery sync transfer call binding mismatch')
            deltas = dict(preempt=0, migrate=0, bh=0)
            required = dict(deltas)
            prefix = transfer['call_sites'] + [transfer['call_site_id']]
            for event in path['events']:
                if event.get('dimension') and event['call_sites'][:len(prefix)] == prefix:
                    dimension = event['dimension']
                    deltas[dimension] += event['delta']
                    required[dimension] = max(required[dimension], -deltas[dimension])
            if transfer['depth_delta'] != deltas or transfer['entry_requirements'] != required:
                raise ValueError('delivery sync transfer depth requirements mismatch')
    for summary in summaries['summaries']:
        for dependency in summary['dependencies']:
            version = dependency.get('summary_version')
            target = summary_bodies.get((dependency['function_id'], dependency['module_id']))
            if version and (target is None or target['summary_version'] != version):
                raise ValueError('delivery summary dependency target mismatch')
            if version is None and target is not None:
                raise ValueError('delivery available summary dependency version missing')
    slice_ids = set(unique(slices['slices'], 'slice_id', 'slice'))
    for item in slices['slices']:
        path = directory / 'slices' / item['file']
        if not path.resolve().is_relative_to(directory / 'slices'):
            raise ValueError('delivery slice path outside artifact directory')
        if digest_file(path) != item['sha256']:
            raise ValueError('delivery slice content changed')
        value = json.loads(path.read_text())
        if value['analysis_run_id'] != run['analysis_run_id']:
            raise ValueError('delivery slice analysis run mismatch')
        if value['root_node_id'] != item['root_node_id'] or value['root_node_id'] not in nodes:
            raise ValueError('delivery slice root mismatch')
        if value['summary_versions'] != item['summary_versions']:
            raise ValueError('delivery slice index dependency mismatch')
        if value['slice_id'] != item['slice_id'] or value['input_index_sha256'] != input_hash:
            raise ValueError('delivery slice identity mismatch')
        if value['resource_graph_version'] != slices['resource_graph_version'] or not set(value['summary_versions']) <= versions:
            raise ValueError('delivery slice dependency mismatch')
    obligations = unique(proofs['obligations'], 'obligation_id', 'proof obligation')
    if proofs['global_safety_proven'] is not False:
        raise ValueError('delivery invalid global proof closure')
    for item in proofs['obligations']:
        if (item['analysis_run_id'] != run['analysis_run_id'] or
                item['target_config_sha256'] != run['config_hash'] or
                item['input_index_sha256'] != input_hash or
                item['resource_graph_version'] != slices['resource_graph_version']):
            raise ValueError('delivery proof input identity mismatch')
        if not set(item['slice_ids']) <= slice_ids or not set(item['summary_versions']) <= versions:
            raise ValueError('delivery proof references unknown slice or summary')
        if item['closure_scope'] != 'THIS_VALIDATION_OBLIGATION_ONLY' or item['global_safety_proven']:
            raise ValueError('delivery invalid proof closure scope')
        if item['closed'] and item['result'] != 'UNSAT':
            raise ValueError('delivery non-UNSAT obligation closed')
        for record in item['path_records']:
            identity = record.get('path_identity', {})
            for field in ('joint_path_id', 'task_joint_path_id', 'irq_joint_path_id'):
                if identity.get(field) and identity[field] not in joint_paths:
                    raise ValueError('delivery proof joint path missing')
        for relative, expected in item['artifact_sha256'].items():
            path = (directory / relative).resolve()
            if not path.is_relative_to(directory) or digest_file(path) != expected:
                raise ValueError('delivery proof input artifact changed')
    closed = proofs['closed_obligation_ids']
    if len(closed) != len(set(closed)) or set(closed) != {key for key, item in obligations.items() if item['closed']}:
        raise ValueError('delivery closed obligation list mismatch')
    referenced = set()
    for rule, rows in report['results'].items():
        for ordinal, row in enumerate(rows):
            if not set(row['proof_obligation_ids']) <= set(obligations):
                raise ValueError('delivery candidate proof obligation missing')
            candidate = row.get('static', row.get('candidate', {}))
            candidate_id = row.get('candidate_id') or candidate.get('candidate_id') or make_id('SCENARIO_CANDIDATE', row.get('scenario'), ordinal)
            validation = row['validation']
            invariants = validation.get('invariants') or [dict(result=validation.get('result', 'Unknown'),
                                                             retain_candidate=validation.get('retain_candidate', True))]
            if len(invariants) != len(row['proof_obligation_ids']):
                raise ValueError('delivery candidate invariant obligation count mismatch')
            for identifier, invariant in zip(row['proof_obligation_ids'], invariants):
                obligation = obligations[identifier]
                if obligation.get('resolved_subobligations', []) != row.get('resolved_subobligations', []):
                    raise ValueError('delivery resolved subobligation binding mismatch')
                if identifier in referenced or obligation['rule'] != rule or obligation['candidate_id'] != candidate_id:
                    raise ValueError('delivery candidate proof binding mismatch')
                expected_result = invariant.get('result', 'Unknown')
                expected_closed = expected_result == 'UNSAT' and invariant.get('retain_candidate') is False
                if (obligation['invariant_id'] != invariant.get('invariant_id') or
                        obligation['invariant_index'] != invariant.get('invariant_index') or
                        obligation['result'] != expected_result or obligation['closed'] is not expected_closed):
                    raise ValueError('delivery validation obligation result mismatch')
                referenced.add(identifier)
    if referenced != set(obligations):
        raise ValueError('delivery orphan proof obligation')
    return dict(schema_version=1, analysis_run_id=run['analysis_run_id'], status='CONSISTENT_WITHIN_RECORDED_SCOPE',
                input_index_sha256=input_hash, artifact_sha256=files,
                counts=dict(graph_nodes=len(nodes), graph_edges=len(graph['edges']),
                            summaries=len(summaries['summaries']), slices=len(slice_ids),
                            obligations=len(obligations), coverage_gaps=len(coverage['gaps'])),
                pending=dict(summary_tasks=len(summaries['pending_queue']), slice_roots=len(slices['pending_root_nodes'])),
                global_safety_proven=False, confirmed_vulnerabilities='NOT_ESTABLISHED_BY_DELIVERY_CHECK')
