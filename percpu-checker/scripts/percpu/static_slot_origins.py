"""以完整 native 用途普查建立私有静态指针槽位的保守来源上界，不猜最后写入。"""
from collections import defaultdict


def static_slot_origins(events):
    """保留初始 NULL 和分配失败；静态分配站点始终不等于动态对象代次。"""
    audits = defaultdict(list)
    accesses = defaultdict(list)
    allocations = {}
    for event in events:
        if event['kind'] == 'resource_address_uses':
            audits[event['root_value_id']].append(event)
            if event.get('allocation_id'):
                allocations[event['root_value_id']] = event['allocation_id']
        if event['kind'] in ('resource_slot_read', 'resource_slot_write'):
            accesses[event['slot_global_id']].append(event)
    results = []
    for root, rows in sorted(accesses.items()):
        rows = sorted(rows, key=lambda row: (row['access_site_id'], row['kind']))
        evidence = audits[root]
        native = evidence[0] if len(evidence) == 1 else {}
        uses = [use for use in native.get('uses', []) if use['role'] == 'MEMORY_ADDRESS_USE']
        width = native.get('pointer_slot_width')
        reasons = []
        if not native or native.get('externally_visible') or native.get('allocation_root') or native.get('budget_exhausted') or any(native.get(key, 1) for key in ('export_count', 'unknown_count', 'module_assembly_references')):
            reasons.append('ADDRESS_USE_CENSUS_NOT_CLOSED')
        if not native.get('null_pointer_initializer'):
            reasons.append('SUPPORTED_INITIALIZER_MISSING')
        if width != 8 or not native.get('target_triple', '').startswith('x86_64'):
            reasons.append('TARGET_POINTER_REPRESENTATION_UNSUPPORTED')
        native_sites = {use.get('site', {}).get('access_site_id') for use in uses}
        observed_sites = {row['access_site_id'] for row in rows}
        if native_sites != observed_sites or not uses:
            reasons.append('MEMORY_SITE_COVERAGE_MISMATCH')
        if any(not use.get('direct_root_address') or not use.get('pointer_access') or use.get('width_bytes') != width or use.get('alignment', 0) < (width or 1) or use.get('operation') not in ('read', 'write') for use in uses):
            reasons.append('PARTIAL_INDIRECT_OR_UNSUPPORTED_MEMORY_ACCESS')
        if any(row['slot_byte_offset'] != 0 or row['slot_width_bytes'] != width for row in rows):
            reasons.append('SLOT_LAYOUT_MISMATCH')
        origins = [dict(kind='NULL', source='STATIC_INITIALIZER_OR_ALLOCATION_FAILURE')]
        writes = [row for row in rows if row['kind'] == 'resource_slot_write']
        for row in writes:
            reference = row['pointer_value']
            identifier = row['pointer_value_id']
            if identifier in allocations:
                origins.append(dict(kind='ALLOCATION_SITE', root=allocations[identifier], pointer_value_id=identifier))
            elif reference['value_kind'] in ('GLOBAL', 'RESOURCE'):
                origins.append(dict(kind=reference['value_kind'], root=identifier, pointer_value_id=identifier))
            elif reference.get('operand_ir') != 'null':
                reasons.append('STORE_SOURCE_NOT_SUPPORTED')
        reads = [dict(access_site_id=row['access_site_id'], pointer_value_id=row['pointer_value_id'], function=row['function']) for row in rows if row['kind'] == 'resource_slot_read']
        lifecycle_reasons = list(reasons)
        consumer_audits = []
        allowed_roles = {'MEMORY_ADDRESS_USE', 'ADDRESS_COMPARISON', 'DEBUG_ONLY'}
        for read in reads:
            consumers = audits[read['pointer_value_id']]
            consumer = consumers[0] if len(consumers) == 1 else None
            if consumer is None or consumer.get('budget_exhausted') or consumer.get('unknown_count') or any(use['role'] not in allowed_roles for use in consumer.get('uses', [])):
                lifecycle_reasons.append('LOADED_POINTER_USES_NOT_CLOSED')
            else:
                consumer_audits.append(consumer['audit_id'])
        allocation_audits = []
        for origin in origins:
            if origin['kind'] == 'NULL':
                continue
            sources = audits[origin['pointer_value_id']]
            allocation = sources[0] if len(sources) == 1 else None
            if origin['kind'] != 'ALLOCATION_SITE' or allocation is None or allocation.get('budget_exhausted') or allocation.get('unknown_count'):
                lifecycle_reasons.append('ALLOCATION_USES_NOT_CLOSED')
                continue
            allocation_audits.append(allocation['audit_id'])
            for use in allocation['uses']:
                if use['role'] in allowed_roles:
                    continue
                expected = use['role'] == 'ADDRESS_PUBLICATION' and use.get('destination_id') == root and use.get('byte_offset') == 0 and use.get('width_bytes') == width and use.get('pointer_store') and use.get('site', {}).get('access_site_id') in {row['access_site_id'] for row in writes}
                if not expected:
                    lifecycle_reasons.append('ALLOCATION_EXPORTED_OUTSIDE_CLOSED_SLOT')
        lifecycle = dict(result='NO_EXPLICIT_FREE_OR_EXTERNAL_HANDOFF_IN_MODEL' if not lifecycle_reasons else 'POINTEE_USE_COVERAGE_PARTIAL',
            complete_in_model=not lifecycle_reasons, reasons=sorted(set(lifecycle_reasons)), consumer_audit_ids=consumer_audits,
            allocation_audit_ids=allocation_audits, initialized_payload_proven=False, lifecycle_order_proven=False,
            scope='EXPLICIT_POINTER_USES_ONLY_NOT_PUBLICATION_ORDER_OR_DYNAMIC_GENERATION')
        results.append(dict(slot_global_id=root, symbol=rows[0]['slot_symbol'], slot_id=rows[0]['slot_id'],
            native_audit_id=native.get('audit_id'), result='COMPLETE_STATIC_MAY_ORIGIN_SET_IN_MODEL' if not reasons else 'STATIC_MAY_ORIGIN_SET_PARTIAL',
            complete_in_model=not reasons, reasons=sorted(set(reasons)), origins=origins, reads=reads, pointee_use_review=lifecycle,
            write_sites=sorted(row['access_site_id'] for row in writes),
            assumptions=['explicit LLVM address model; no hidden/fabricated address writes', 'aligned full-width x86-64 pointer accesses; no claim about data publication ordering'],
            current_reaching_write_proven=False, dynamic_generation_proven=False, nonnull_proven=False, lifetime_proven=False,
            scope='STATIC_SOURCE_UPPER_BOUND_NOT_REACHABILITY_OR_CURRENT_VALUE'))
    return results


def add_static_slot_origins(events, node, edge):
    """每次读取独立绑定来源上界；不得加入确定到达写入或对象实例相同的边。"""
    rows = static_slot_origins(events)
    for item in rows:
        if not item['complete_in_model']:
            continue
        for read in item['reads']:
            for origin in item['origins']:
                if origin['kind'] == 'NULL':
                    continue
                source = node(origin['root'], 'ALLOCATION_SITE' if origin['kind'] == 'ALLOCATION_SITE' else 'RESOURCE' if origin['kind'] == 'RESOURCE' else 'GLOBAL_OBJECT')
                edge(source, read['pointer_value_id'], 'STATIC_SLOT_MAY_ORIGIN_TO_LOAD', dict(slot_origin_review=item, read=read, origin=origin))
    return rows
