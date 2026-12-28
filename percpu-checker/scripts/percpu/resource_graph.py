"""将既有索引事实组织成保守资源传播图，不据此证明对象实例相同。"""
import hashlib
import json

from percpu.identity import make_id
from percpu.pointer_store_graph import add_pointer_store_graph
from percpu.static_slot_origins import add_static_slot_origins


def resource_graph_version(graph):
    """对结构相等的图使用规范键顺序，输入遍历顺序不应改变切片版本。"""
    canonical = json.dumps(graph, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
    return make_id('RESOURCE_GRAPH_VERSION', hashlib.sha256(canonical.encode()).hexdigest())


def build_resource_graph(events, run, summaries=None, executions=None):
    """保存资源、字段和摘要实例的证据边，未导出的中间传播显式留缺口。"""
    nodes = {}
    edges = {}
    gaps = {}
    address_audits = {}

    def node(identifier, kind, **attributes):
        """以已有实体身份去重，字段节点仅表示结构位置。"""
        item = nodes.setdefault(identifier, dict(id=identifier, kind=kind))
        for key, value in attributes.items():
            if key in item and item[key] != value:
                raise ValueError('inconsistent resource graph node attributes')
            item[key] = value
        return identifier

    def edge(source, target, relation, event):
        """每条边携带完整原始索引证据，保留同步与控制条件。"""
        identifier = make_id('FRG_EDGE', run['analysis_run_id'], relation, event)
        edges[identifier] = dict(id=identifier, source=source, target=target,
                                relation=relation, evidence=event,
                                instance_status='NOT_PROVEN', execution='MAY_EXECUTE')

    def gap(reason, event=None):
        """无法归属资源的诊断保持运行级，不要求存在候选。"""
        item = dict(reason=reason, status='UNKNOWN')
        if event is not None:
            item['evidence'] = event
            for key in ('resource_id', 'function_id', 'access_site_id', 'module_id'):
                if key in event:
                    item[key] = event[key]
        gaps[make_id('FRG_GAP', item)] = item

    model_modules = {event['module_id'] for event in events
                     if event['kind'] == 'resource_flow_model' and
                     event.get('model') == 'BOUNDED_DIRECT_RETURN_PRIVATE_SLOT_V1'}
    input_modules = {event['module_id'] for event in events if event['kind'] == 'module'}
    for event in events:
        for step in event.get('resource_flow', []):
            source_id = step.get('source_value_id')
            target_id = step.get('target_value_id')
            if not source_id or not target_id:
                gap('FLOW_VALUE_IDENTITY_MISSING', event)
                continue
            node(source_id, 'RESOURCE' if step['source']['value_kind'] == 'RESOURCE' else 'POINTER_VALUE',
                 value=step['source'])
            node(target_id, 'POINTER_VALUE', value=step['target'])
            evidence = dict(event, resource_flow_step=step)
            # 同一事件的多条同类边仍须分别按端点保存。
            private_slot = step.get('private_slot')
            if private_slot and private_slot.get('slot_id'):
                slot_id = private_slot['slot_id']
                node(slot_id, 'PRIVATE_POINTER_SLOT', root=private_slot['root'],
                     byte_offset=private_slot['byte_offset'], width_bytes=private_slot['width_bytes'])
                snapshot = node(make_id('FRG_SLOT_SNAPSHOT', slot_id, target_id),
                                'PRIVATE_SLOT_SNAPSHOT', load_value_id=target_id)
                edge(slot_id, snapshot, 'STRUCTURAL_SLOT_LOCATION', evidence)
                edge(source_id, snapshot, 'PRIVATE_SLOT_REACHING_SOURCE', evidence)
                edge(snapshot, target_id, 'PRIVATE_SLOT_SNAPSHOT_TO_LOAD', evidence)
            edge(source_id, target_id, step['relation'], evidence)
        pointer_id = event.get('pointer_value_id')
        if pointer_id:
            pointer_kind = 'RESOURCE' if event['pointer_value']['value_kind'] == 'RESOURCE' else 'POINTER_VALUE'
            node(pointer_id, pointer_kind, value=event['pointer_value'])
        kind = event['kind']
        if kind == 'resource_address_uses':
            address_audits[event['audit_id']] = event
            root = event['root_value_id']
            reference = event['root_value']
            root_kind = 'RESOURCE' if reference['value_kind'] == 'RESOURCE' else 'GLOBAL_OBJECT' if reference['value_kind'] == 'GLOBAL' else 'POINTER_VALUE'
            node(root, root_kind, value=reference)
            if event.get('allocation_id'):
                allocation = node(event['allocation_id'], 'ALLOCATION_SITE')
                edge(allocation, root, 'ALLOCATION_SITE_TO_POINTER_VALUE', dict(audit_id=event['audit_id'], module_id=event['module_id']))
            for use in event['uses']:
                evidence = dict(audit_id=event['audit_id'], module_id=event['module_id'], use=use)
                address = node(use['address_value_id'], root_kind if use['address_value_id'] == root else 'POINTER_VALUE', value=use['address_value'])
                target = node(use['use_id'], 'ADDRESS_USE', role=use['role'], access_site_id=use.get('site', {}).get('access_site_id'))
                edge(address, target, 'ADDRESS_USE_CLASSIFICATION', evidence)
                if use['role'] == 'CALL_ARGUMENT_EXPORT' and use.get('callee_id') and 'argument_index' in use:
                    parameter = node(make_id('FRG_CALL_PARAMETER_INSTANCE', use['site']['access_site_id'], use['callee_id'], use['argument_index']),
                        'CALL_PARAMETER_INSTANCE', callee_id=use['callee_id'], argument_index=use['argument_index'],
                        call_site_id=use['site']['access_site_id'], scope='THIS_STATIC_CALL_ONLY_NOT_CROSS_INVOCATION_OBJECT')
                    edge(address, parameter, 'ACTUAL_ADDRESS_TO_CALL_PARAMETER', evidence)
                if use['role'] in ('ADDRESS_PUBLICATION', 'GLOBAL_INITIALIZER_PUBLICATION'):
                    owner_id = use.get('owner_id', use.get('destination_id'))
                    if owner_id:
                        owner_ref = use.get('owner', use.get('destination'))
                        node(owner_id, 'GLOBAL_OBJECT' if owner_ref['value_kind'] == 'GLOBAL' else 'POINTER_VALUE', value=owner_ref)
                        if use.get('pointer_store') and owner_ref['value_kind'] == 'GLOBAL':
                            slot = node(make_id('FRG_SLOT', owner_id, use['byte_offset'], use['width_bytes']), 'SHARED_POINTER_SLOT',
                                        slot_global_id=owner_id, byte_offset=use['byte_offset'], width_bytes=use['width_bytes'])
                        else:
                            slot = node(make_id('ADDRESS_EXPORT_SLOT', owner_id, use.get('byte_offset'), use.get('width_bytes')),
                                        'ADDRESS_PUBLICATION_SLOT', owner_id=owner_id, byte_offset=use.get('byte_offset'), width_bytes=use.get('width_bytes'))
                        edge(address, slot, 'GLOBAL_INITIALIZER_PUBLICATION' if use['role'] == 'GLOBAL_INITIALIZER_PUBLICATION' else 'ADDRESS_PUBLICATION_OBSERVED', evidence)
                if use['role'] == 'UNKNOWN_USE':
                    gap('ADDRESS_USE_NOT_SUPPORTED', evidence)
            if event['budget_exhausted']:
                gap('ADDRESS_USE_BUDGET_EXCEEDED', dict(audit_id=event['audit_id'], module_id=event['module_id']))
            continue
        if kind in ('pointer_target_unresolved', 'indirect_call', 'unresolved_inline_asm'):
            gap('UNRESOLVED_' + kind.upper(), event)
        if kind == 'call_edge' and not event.get('callee_defined', False):
            gap('CALLEE_BODY_NOT_AVAILABLE_AT_SCAN', event)
        if kind in ('resource_slot_read', 'resource_slot_write', 'resource_slot_use'):
            slot = event.get('slot_id')
            if not slot or not pointer_id:
                gap('SHARED_SLOT_IDENTITY_MISSING', event)
                continue
            node(slot, 'SHARED_POINTER_SLOT', slot_global_id=event['slot_global_id'],
                 byte_offset=event['slot_byte_offset'], width_bytes=event['slot_width_bytes'])
            if kind == 'resource_slot_write':
                edge(pointer_id, slot, 'SHARED_SLOT_WRITE_OBSERVATION', event)
            elif kind == 'resource_slot_use':
                read_id = event.get('slot_read_value_id')
                if not read_id:
                    gap('SHARED_SLOT_READ_VALUE_MISSING', event)
                    continue
                node(read_id, 'POINTER_VALUE', value=event['slot_read_value'])
                edge(slot, read_id, 'SHARED_SLOT_READ_OBSERVATION', event)
                observation = node(make_id('FRG_OBSERVATION', event), 'OBSERVATION',
                                   access_site_id=event['access_site_id'], function_id=event['function_id'])
                edge(pointer_id, observation, 'SHARED_SLOT_DEREFERENCE', event)
                gap('SHARED_SLOT_ORDER_AND_REACHING_WRITE_UNKNOWN', event)
            else:
                edge(slot, pointer_id, 'SHARED_SLOT_READ_OBSERVATION', event)
                gap('SHARED_SLOT_ORDER_AND_REACHING_WRITE_UNKNOWN', event)
            continue
        resource = event.get('resource_id')
        if kind == 'resource' and resource:
            node(resource, 'RESOURCE', symbol=event.get('symbol'))
        if kind not in ('access', 'summary_access', 'acquire', 'resource_slot_publication'):
            continue
        site = event.get('access_site_id')
        if not resource or not site:
            gap('PROPAGATION_IDENTITY_MISSING', event)
            continue
        node(resource, 'RESOURCE', symbol=event.get('symbol'))
        target = node(make_id('FRG_OBSERVATION', event), 'OBSERVATION',
                      access_site_id=site, function_id=event.get('function_id'))
        origin = resource
        if kind in ('access', 'summary_access') and event.get('offset_status') == 'KNOWN':
            origin = node(make_id('FRG_FIELD', resource, event['byte_offset'],
                                  event.get('access_bytes')), 'FIELD',
                          resource_id=resource, byte_offset=event['byte_offset'],
                          access_bytes=event.get('access_bytes'))
            edge(resource, origin, 'STRUCTURAL_FIELD', event)
        elif kind in ('access', 'summary_access'):
            gap('FIELD_OFFSET_UNKNOWN', event)
        if kind == 'summary_access':
            summary = event.get('summary_access_id')
            if summary and event.get('callee_access_site_id'):
                node(summary, 'PARAMETER_SUMMARY_INSTANCE',
                     callee_access_site_id=event['callee_access_site_id'],
                     argument_index=event.get('argument_index'))
                edge(origin, summary, 'ACTUAL_TO_PARAMETER_ACCESS', event)
                origin = summary
            else:
                gap('SUMMARY_IDENTITY_MISSING', event)
        edge(origin, target, kind.upper(), event)
        if pointer_id:
            edge(pointer_id, target, 'POINTER_VALUE_TO_OBSERVATION', event)
        if event.get('resource_flow_scope') == 'ACTUAL_ARGUMENT_ONLY':
            gap('CALLEE_SUMMARY_INTERMEDIATE_FLOW_NOT_EXPORTED', event)
        if event.get('provenance_status') != 'RESOLVED_WITHIN_MODEL':
            gap('RESOURCE_PROVENANCE_INCOMPLETE', event)
    # 旧索引不能因新代码存在而冒记已导出，混合扫描也必须逐模块提示。
    if not input_modules or input_modules - model_modules:
        gap('RETURN_FLOW_INTERMEDIATE_EDGES_NOT_EXPORTED')
        gap('CROSS_ENTRY_SLOT_FLOW_NOT_EXPORTED')
    else:
        gap('CROSS_ENTRY_SLOT_FLOW_NOT_VERIFIED')
    if any(event['kind'] == 'resource_slot_read' for event in events):
        gap('SHARED_SLOT_PARTIAL_WRITES_AND_ALIAS_EFFECTS_NOT_MODELED')
    if executions is not None:
        if executions['analysis_run_id'] != run['analysis_run_id']:
            raise ValueError('joint graph analysis run mismatch')
        for root in executions['roots']:
            for path in root['paths']:
                if not path['complete']:
                    continue
                for observation in path['events']:
                    write = observation.get('reaching_write')
                    value = observation.get('loaded_pointer')
                    if not write or not value or value['kind'] not in ('RESOURCE', 'ALLOCATION'):
                        continue
                    origin = node(value['root'], 'RESOURCE' if value['kind'] == 'RESOURCE' else 'JOINT_ALLOCATION_GENERATION')
                    evidence = dict(observation, joint_path_id=path['path_id'], assumptions=path['assumptions'],
                                    root_function_id=root['function_id'], instance_relation='SAME_WITHIN_DECLARED_JOINT_PATH')
                    publication = node(make_id('JOINT_PUBLICATION', path['path_id'], write['instance_site_id']),
                                       'JOINT_SLOT_WRITE', access_site_id=write['site'], function_id=write['function_id'])
                    snapshot = node(make_id('JOINT_SLOT_SNAPSHOT', path['path_id'], observation['instance_site_id']),
                                    'OBSERVATION', access_site_id=observation['site'], function_id=observation['function_id'])
                    edge(origin, publication, 'JOINT_POINTER_PUBLICATION', evidence)
                    edge(publication, snapshot, 'JOINT_REACHING_WRITE_SNAPSHOT', evidence)
    derived = []
    if summaries is not None:
        if summaries['analysis_run_id'] != run['analysis_run_id']:
            raise ValueError('summary graph analysis run mismatch')
        for item in summaries['gaps']:
            gap(item['reason'], item)
        for summary in summaries['summaries']:
            for effect in summary['effects']:
                origin_kind = effect['kind']
                if origin_kind not in ('RESOURCE', 'SLOT', 'ALLOCATION'):
                    continue
                source_id = effect['root']
                node(source_id, {'RESOURCE': 'RESOURCE', 'SLOT': 'SHARED_POINTER_SLOT',
                                 'ALLOCATION': 'ALLOCATION_SITE'}[origin_kind])
                event = dict(effect, summary_version=summary['summary_version'],
                             summary_function_id=summary['function_id'],
                             summary_module_id=summary['module_id'],
                             execution='MAY_EXECUTE', instance_status='NOT_PROVEN', verdict='Unknown')
                event['derived_access_id'] = make_id('SUMMARY_DERIVED_ACCESS', run['analysis_run_id'], event)
                target = node(event['derived_access_id'], 'SUMMARY_ACCESS', access_site_id=effect['access_site_id'],
                              function_id=effect['function_id'], summary_version=summary['summary_version'])
                edge(source_id, target, 'SUMMARY_DERIVED_ACCESS', event)
                if event.get('operation') == 'publish' and event.get('slot_id'):
                    node(event['slot_id'], 'SHARED_POINTER_SLOT')
                    edge(source_id, event['slot_id'], 'SUMMARY_SLOT_PUBLICATION', event)
                derived.append(event)
    derived.sort(key=lambda item: item['derived_access_id'])
    add_pointer_store_graph(events, node, edge, gap)
    slot_origins = add_static_slot_origins(events, node, edge)
    return dict(schema_version=1, analysis_run_id=run['analysis_run_id'],
                scope='INDEXED_PROVENANCE_FACTS', status='PARTIAL',
                derived_accesses=derived,
                static_slot_origins=slot_origins,
                address_use_audits=[address_audits[key] for key in sorted(address_audits)],
                nodes=sorted(nodes.values(), key=lambda item: item['id']),
                edges=sorted(edges.values(), key=lambda item: item['id']), gaps=sorted(gaps.values(), key=lambda item: make_id('FRG_GAP', item)))
