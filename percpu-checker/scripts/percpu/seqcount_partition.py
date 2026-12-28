"""按真实访问站点划分 aperfmperf 已观察写入；不把索引清单冒充全部别名/写者证明。"""
from percpu.identity import make_id


def partition_observed_writes(indexed, regions):
    """协议写站点必须齐全；额外 payload 写、未知宽度及未支持的 RMW 均保留 Unknown。"""
    if regions.get('status') != 'BOUND_ACTUAL_IR_REGIONS':
        return dict(status='UNKNOWN', reason='SEQCOUNT_IR_REGIONS_REQUIRED', global_safety_proven=False)
    resource = regions['resource_id']
    expected = {access['access_site_id']: access for record in regions['records'] for access in record['accesses'] if access['operation'] == 'write'}
    observed = [event for event in indexed if event['kind'] == 'access' and event.get('resource_id') == resource and event.get('operation') != 'read']
    classified = []
    gaps = []
    covered = set()
    for event in observed:
        site = event['access_site_id']
        offset = event.get('byte_offset')
        width = event.get('access_bytes')
        role = 'UNKNOWN_WRITE'
        known = expected.get(site)
        if event.get('operation') == 'write' and type(offset) is int and type(width) is int and width > 0:
            if known and offset == known['byte_offset'] and width == (4 if offset == 0 else 8):
                role = known['role']
                covered.add(site)
            elif (offset, width) in ((32, 8), (40, 8)):
                role = 'BASELINE_APERF' if offset == 32 else 'BASELINE_MPERF'
        if role == 'UNKNOWN_WRITE':
            gaps.append(dict(reason='OBSERVED_WRITE_NOT_COVERED_BY_PROTOCOL_OR_BASELINE', access_site_id=site))
        classified.append(dict(access_site_id=site, access_event_id=event.get('access_event_id'),
            function=event.get('function'), module_id=event.get('module_id'), operation=event.get('operation'),
            byte_offset=offset, access_bytes=width, cpu_selector=event.get('cpu_selector'), role=role))
    if covered != set(expected):
        gaps.append(dict(reason='PROTOCOL_WRITE_SITES_MISSING_FROM_INDEX', access_site_ids=sorted(set(expected) - covered)))
    result = dict(model='APERF_OBSERVED_WRITE_PARTITION_V1', resource_id=resource,
        status='OBSERVED_MODULE_WRITES_PARTITIONED' if not gaps else 'UNKNOWN',
        writes=classified, gaps=gaps, protocol_write_sites=sorted(expected),
        scope='OBSERVED_ACCESS_EVENTS_ONLY_NOT_ALL_MEMORY_SIDE_EFFECTS',
        assumptions=['target aperfmperf source/layout contract checked separately by audit_seqcount'],
        remaining_unknowns=['OPAQUE_OR_UNRESOLVED_MEMORY_EFFECTS_AND_ALIASES', 'ALL_CALLERS_AND_WRITER_SERIALIZATION'],
        global_safety_proven=False)
    result['partition_id'] = make_id('OBSERVED_SEQCOUNT_WRITES', result)
    return result
