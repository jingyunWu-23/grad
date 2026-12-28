"""绑定候选、摘要、切片与有限求解记录，UNSAT 只关闭明确列出的验证义务。"""
from collections import defaultdict
import json
from pathlib import Path

from percpu.identity import make_id
from percpu.replay import digest_file


def request_evidence(request, selected, run, graph, slices, summaries, regions=()):
    """请求只引用本次已有的切片和摘要，不把缺少的实例或路径假设补成事实。"""
    if request['analysis_run_id'] != run['analysis_run_id']:
        raise ValueError('request evidence analysis run mismatch')
    nodes = {node['id']: node for node in graph['nodes']}
    sites = {event['access_site_id'] for event in selected}
    bodies = {(event['function_id'], event['module_id']) for event in selected}
    references = [item for item in slices['slices'] if nodes[item['root_node_id']].get('access_site_id') in sites]
    covered = {nodes[item['root_node_id']].get('access_site_id') for item in references}
    return dict(schema_version='FRG_EVIDENCE_V1', analysis_run_id=run['analysis_run_id'],
                input_index_sha256=graph['input_index_sha256'], target_config_sha256=run['config_hash'],
                resource_graph_version=slices['resource_graph_version'],
                summary_versions=sorted({item['summary_version'] for item in summaries['summaries']
                                         if (item['function_id'], item['module_id']) in bodies} |
                                        {version for item in references for version in item['summary_versions']}),
                slice_ids=sorted(item['slice_id'] for item in references),
                region_ids=sorted(regions),
                observation_event_ids=sorted(event['access_event_id'] for event in selected if event['operation'] == 'read'),
                mapping_status='REFERENCED_WITHIN_SLICE_BUDGET' if sites <= covered else 'PARTIAL_SLICE_COVERAGE',
                instance_status='NOT_PROVEN')


def proof_obligations(results, bound, run, graph, slices, summaries, output):
    """逐候选及逐不变量记录模型假设、观察点、路径和 SMT，拒绝扩大有限 UNSAT。"""
    output = Path(output)
    sites_to_slices = defaultdict(set)
    nodes = {node['id']: node for node in graph['nodes']}
    for item in slices['slices']:
        site = nodes[item['root_node_id']].get('access_site_id')
        if site:
            sites_to_slices[site].add(item['slice_id'])
    versions_by_body = {(item['function_id'], item['module_id']): item['summary_version'] for item in summaries['summaries']}
    by_id = {event['access_event_id']: event for event in bound}
    records = []
    gaps = []
    for rule, rows in results.items():
        for ordinal, row in enumerate(rows):
            candidate = row.get('static', row.get('candidate', {}))
            candidate_id = row.get('candidate_id') or candidate.get('candidate_id') or make_id('SCENARIO_CANDIDATE', row.get('scenario'), ordinal)
            request_id = row.get('request_id', row.get('candidate_id'))
            folder = output / 'requests' / request_id if request_id and Path(request_id).name == request_id else None
            request = {}
            paths = []
            artifact_hashes = {}
            if folder:
                for name in ('input.json', 'path-results.json', 'path-summary.json',
                             'review/llm_output.json', 'review/validation.json'):
                    path = folder / name
                    if path.is_file():
                        artifact_hashes[str(path.relative_to(output))] = digest_file(path)
                        if name == 'input.json':
                            request = json.loads(path.read_text())
                        elif name == 'path-results.json':
                            paths = json.loads(path.read_text())
            selected_ids = [candidate.get('task_event_id'), candidate.get('irq_event_id')]
            selected = [by_id[identifier] for identifier in selected_ids if identifier in by_id]
            selected_sites = {event['access_site_id'] for event in selected}
            for key in ('access_site_id', 'callee_access_site_id', 'free_id', 'use_id'):
                if candidate.get(key):
                    selected_sites.add(candidate[key])
            propagation = row.get('propagation_evidence', [])
            if isinstance(propagation, dict):
                propagation = [propagation]
            for item in propagation:
                for key in ('acquire_site_id', 'use_site_id', 'free_site_id'):
                    if item.get(key):
                        selected_sites.add(item[key])
            evidence = request.get('analysis_evidence', {})
            slice_ids = sorted(set(evidence.get('slice_ids', [])) |
                               {identifier for site in selected_sites for identifier in sites_to_slices[site]} |
                               {identifier for item in propagation for identifier in item.get('slice_ids', [])})
            versions = set(evidence.get('summary_versions', []))
            for item in propagation:
                versions.update(item.get('summary_versions', []))
                if item.get('summary_version'):
                    versions.add(item['summary_version'])
            for event in selected:
                version = versions_by_body.get((event['function_id'], event['module_id']))
                if version:
                    versions.add(version)
            validation = row['validation']
            if row.get('resolved_subobligations'):
                for relative in ('contexts/seqcount-protocol.json', 'contexts/entry-contracts.json', 'contexts/resource-flow-coverage.json'):
                    if (output / relative).is_file():
                        artifact_hashes[relative] = digest_file(output / relative)
            invariants = validation.get('invariants') or [dict(result=validation.get('result', 'Unknown'),
                                                            retain_candidate=validation.get('retain_candidate', True))]
            identifiers = []
            for invariant in invariants:
                index = invariant.get('invariant_index')
                matching = [path for path in paths if index is None or path.get('invariant_index') == index]
                solver_records = []
                assumptions = []
                for path in matching:
                    checked = path.get('result', {})
                    solver_records.append(dict(path_identity={key: path[key] for key in ('task_path_id', 'irq_path_id', 'task_joint_path_id', 'irq_joint_path_id', 'invariant_id', 'invariant_index') if key in path},
                                               result=checked.get('result', 'Unknown'), reason=checked.get('reason'),
                                               smt_record=checked))
                    if checked.get('assumptions'):
                        assumptions.append(dict(joint_execution_assumptions=checked['assumptions']))
                    if checked.get('cut_records') and (output / 'joint-executions.json').is_file():
                        artifact_hashes['joint-executions.json'] = digest_file(output / 'joint-executions.json')
                    trace = path.get('trace', {})
                    assumptions.append({key: trace[key] for key in ('instance_relation', 'initial', 'path_selections', 'irq_at_cuts') if key in trace})
                if not matching and validation.get('smtlib'):
                    solver_records.append(dict(result=validation.get('result'), smt_record=validation))
                for joint in validation.get('joint_execution_records', []):
                    solver_records.append(dict(path_identity=dict(joint_path_id=joint['path_id']),
                                               result=joint['result']['result'], smt_record=joint))
                if validation.get('joint_execution_records'):
                    artifact_hashes['joint-executions.json'] = digest_file(output / 'joint-executions.json')
                value = dict(rule=rule, candidate_id=candidate_id,
                             invariant_id=invariant.get('invariant_id'), invariant_index=index,
                             analysis_run_id=run['analysis_run_id'], target_config_sha256=run['config_hash'],
                             input_index_sha256=graph['input_index_sha256'], resource_graph_version=slices['resource_graph_version'],
                             observation_event_ids=evidence.get('observation_event_ids', sorted(event['access_event_id'] for event in selected if event['operation'] == 'read')),
                             observation_site_ids=sorted(selected_sites), summary_versions=sorted(versions), slice_ids=slice_ids,
                             atomic_region_id=candidate.get('atomic_region_id'),
                             path_records=solver_records, assumptions=assumptions,
                             declared_scenario=row.get('scenario'), propagation_evidence=propagation,
                             semantic_review=row.get('semantic_review'),
                             resolved_subobligations=row.get('resolved_subobligations', []),
                             result=invariant.get('result', 'Unknown'), verdict='Unknown',
                             artifact_sha256=artifact_hashes,
                             closure_scope='THIS_VALIDATION_OBLIGATION_ONLY', global_safety_proven=False)
                identifier = make_id('PROOF_OBLIGATION', value)
                value['obligation_id'] = identifier
                value['closed'] = value['result'] == 'UNSAT' and invariant.get('retain_candidate') is False
                records.append(value)
                identifiers.append(identifier)
                if not value['closed']:
                    gaps.append(dict(reason=validation.get('reason', 'VALIDATION_OBLIGATION_REMAINS_OPEN'),
                                     obligation_id=identifier, rule=rule, candidate_id=candidate_id))
            row['proof_obligation_ids'] = identifiers
    if not records:
        gaps.append(dict(reason='NO_CANDIDATES_DOES_NOT_ESTABLISH_PATH_COVERAGE'))
    return dict(schema_version=1, analysis_run_id=run['analysis_run_id'],
                input_index_sha256=graph['input_index_sha256'], obligations=records,
                closed_obligation_ids=sorted(item['obligation_id'] for item in records if item['closed']),
                gaps=gaps, global_safety_proven=False)
