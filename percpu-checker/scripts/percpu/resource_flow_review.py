"""直接查询现有 FRG 的地址来源路径，结合原始用途普查区分未连通、已发布和未逃逸。"""
from collections import defaultdict, deque

from percpu.identity import make_id
from percpu.resource_graph import resource_graph_version


ADDRESS_RELATIONS = {'ADDRESS_CONVERSION', 'CPU_ADDRESS_ARITHMETIC', 'FIELD_ADDRESS',
                     'PRIVATE_SLOT_REACHING_VALUE', 'PRIVATE_SLOT_REACHING_SOURCE', 'PRIVATE_SLOT_SNAPSHOT_TO_LOAD',
                     'POINTER_VALUE_TO_OBSERVATION'}


def audit_resource_flow(events, run, graph):
    """结构字段边不计作来源证明；用途完整性必须来自 native 普查，不能由图上没边推断。"""
    if graph['analysis_run_id'] != run['analysis_run_id']:
        raise ValueError('RESOURCE_FLOW_REVIEW_RUN_MISMATCH')
    nodes = {node['id']: node for node in graph['nodes']}
    adjacent = defaultdict(list)
    for edge in graph['edges']:
        if edge['relation'] in ADDRESS_RELATIONS:
            adjacent[edge['source']].append(edge)
    accesses = defaultdict(list)
    for event in events:
        if event['kind'] == 'access':
            accesses[event['resource_id']].append(event)
    audits = defaultdict(list)
    for audit in graph.get('address_use_audits', []):
        audits[audit['root_value_id']].append(audit)
    results = []
    for resource in [node for node in graph['nodes'] if node['kind'] == 'RESOURCE']:
        root = resource['id']
        parent = {root: None}
        pending = deque([root])
        while pending:
            for edge in adjacent[pending.popleft()]:
                if edge['target'] not in parent:
                    parent[edge['target']] = edge
                    pending.append(edge['target'])
        paths = []
        for event in accesses[root]:
            targets = [node['id'] for node in nodes.values() if node['kind'] == 'OBSERVATION' and node.get('access_site_id') == event['access_site_id'] and node['id'] in parent]
            route = []
            if targets:
                current = targets[0]
                while parent[current] is not None:
                    edge = parent[current]
                    route.append(edge['id'])
                    current = edge['source']
            paths.append(dict(access_site_id=event['access_site_id'], function=event['function'], operation=event['operation'],
                byte_offset=event.get('byte_offset'), address_origin_connected=bool(targets), edge_ids=list(reversed(route))))
        candidates = audits[root]
        native = candidates[0] if len(candidates) == 1 else None
        observed = {event['access_site_id'] for event in accesses[root]}
        memory_uses = {use['site']['access_site_id'] for use in native['uses'] if use['role'] == 'MEMORY_ADDRESS_USE' and use.get('site')} if native else set()
        closed = bool(native is not None and not native['externally_visible'] and not native['allocation_root'] and
            not native['budget_exhausted'] and native['unknown_count'] == native['export_count'] == native['module_assembly_references'] == 0 and
            memory_uses == observed and observed and all(path['address_origin_connected'] for path in paths))
        results.append(dict(resource_id=root, symbol=resource.get('symbol', resource.get('value', {}).get('symbol')),
            access_count=len(paths), connected_accesses=sum(path['address_origin_connected'] for path in paths), access_paths=paths,
            native_audit_id=native.get('audit_id') if native else None,
            native_memory_use_count=len(memory_uses), unmatched_native_memory_sites=sorted(memory_uses - observed),
            explicit_address_export_count=native.get('export_count') if native else None,
            explicit_write_sites=[dict(access_site_id=event['access_site_id'], function=event['function'], operation=event['operation'],
                                       byte_offset=event.get('byte_offset'), access_bytes=event.get('access_bytes'))
                                  for event in accesses[root] if event['operation'] != 'read'],
            result='NO_EXPLICIT_ADDRESS_EXPORT_IN_BOUND_MODULE_MODEL' if closed else 'ADDRESS_ORIGIN_OR_EXPORT_COVERAGE_PARTIAL',
            address_uses_closed_in_declared_model=closed, cpu_instance_equality_proven=False,
            assumptions=['explicit LLVM address-derived use model; no fabricated/hidden addresses or unmodeled assembly memory writes'],
            remaining_unknowns=['entry synchronization and CPU instance relation', 'memory effects outside the explicit address-origin model'],
            global_safety_proven=False))
    inventories = []
    for audit in graph.get('address_use_audits', []):
        exports = [use for use in audit['uses'] if use['role'] in ('ADDRESS_PUBLICATION', 'GLOBAL_INITIALIZER_PUBLICATION', 'CALL_ARGUMENT_EXPORT', 'RETURN_EXPORT', 'GLOBAL_ALIAS_EXPORT')]
        inventories.append(dict(root_value_id=audit['root_value_id'], root_value=audit['root_value'], allocation_id=audit.get('allocation_id'),
            audit_id=audit['audit_id'], exports=exports, externally_visible=audit['externally_visible'],
            unknown_count=audit['unknown_count'], budget_exhausted=audit['budget_exhausted'], module_assembly_references=audit['module_assembly_references'],
            status='EXPLICIT_EXPORTS_CLASSIFIED' if exports else 'NO_EXPLICIT_EXPORT_OBSERVED',
            current_shared_slot_reaching_write_proven=False))
    result = dict(scope='FRG_ADDRESS_ORIGIN_AND_NATIVE_USE_COVERAGE_V1', analysis_run_id=run['analysis_run_id'],
        input_index_sha256=graph['input_index_sha256'], graph_version=resource_graph_version(graph), resources=results,
        object_export_inventory=inventories, static_slot_origins=graph.get('static_slot_origins', []), global_safety_proven=False)
    result['review_id'] = make_id('RESOURCE_FLOW_REVIEW', result)
    return result


def apply_resource_flow_review(results, review):
    """已连通来源及受限无逃逸结论直接用于逐候选；不移除同步、回绕或实例义务。"""
    resources = {item['resource_id']: item for item in review['resources']}
    records = []
    for rule, rows in results.items():
        for row in rows:
            resource = resources.get(row.get('static', {}).get('resource_id'))
            if resource is None or not resource['access_count']:
                continue
            resolved = []
            if resource['connected_accesses'] == resource['access_count']:
                resolved.append(dict(question='RESOURCE_ADDRESS_ORIGIN_GRAPH_COVERAGE', result='ALL_LISTED_ACCESS_ORIGINS_CONNECTED',
                    resource_id=resource['resource_id'], review_id=review['review_id'], access_count=resource['access_count'],
                    scope='ACTUAL_FRG_ADDRESS_PATHS_NOT_STRUCTURAL_FIELD_EDGES', cpu_instance_equality_proven=False, global_safety_proven=False))
            if resource['address_uses_closed_in_declared_model']:
                resolved.append(dict(question='OBJECT_ADDRESS_ESCAPE_IN_COMPILED_MODULE', result=resource['result'],
                    resource_id=resource['resource_id'], native_audit_id=resource['native_audit_id'], review_id=review['review_id'],
                    assumptions=resource['assumptions'], remaining_unknowns=resource['remaining_unknowns'], global_safety_proven=False))
                resolved.append(dict(question='EXPLICIT_WRITER_ADDRESS_COVERAGE', result='ALL_EXPLICIT_WRITER_SITES_ENUMERATED_IN_MODEL',
                    resource_id=resource['resource_id'], review_id=review['review_id'], write_sites=resource['explicit_write_sites'],
                    scope='BOUND_ADDRESS_ORIGIN_MODEL_NOT_HIDDEN_ASSEMBLY_OR_FABRICATED_ADDRESSES', global_safety_proven=False))
                remaining = row.get('validation', {}).get('remaining_unknowns')
                if remaining and 'ALL_WRITERS_AND_SERIALIZATION' in remaining:
                    row['validation']['remaining_unknowns'] = ['EXPLICIT_WRITER_ENTRY_COVERAGE_AND_SERIALIZATION' if item == 'ALL_WRITERS_AND_SERIALIZATION' else item for item in remaining]
                    row['validation']['remaining_unknowns'].append('MEMORY_EFFECTS_OUTSIDE_EXPLICIT_ADDRESS_ORIGIN_MODEL')
            if resolved:
                row.setdefault('resolved_subobligations', []).extend(resolved)
                row['resource_flow_review'] = dict(review_id=review['review_id'], resource_id=resource['resource_id'],
                    origin_paths_connected=True, explicit_address_escape_resolved_in_model=resource['address_uses_closed_in_declared_model'],
                    remaining_unknowns=resource['remaining_unknowns'])
                records.append(dict(candidate_id=row['candidate_id'], rule=rule, resolutions=resolved, verdict='Unknown'))
    return records
