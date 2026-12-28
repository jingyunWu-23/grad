"""把联合执行中的摘要访问绑定回真实源码，语义复核不认证入口或 CPU 实例。"""
from percpu.identity import make_id


def summary_accesses(row, executions, indexed, entities, limit=64):
    """只接受同一路径上的获取与使用，缺少调试校验和时由请求构造器拒绝。"""
    proof = row['propagation_evidence']
    bodies = {(event['function_id'], event['module_id']): event for event in indexed if event['kind'] == 'function'}
    selected = {}
    for root in executions['roots']:
        if root['function_id'] != proof['summary_function_id']:
            continue
        for path in root['paths']:
            if not path['complete']:
                continue
            for event in path['events']:
                pointer = event.get('pointer', {})
                if (event['site'] != proof['use_site_id'] or pointer.get('root') != proof['resource_id'] or
                        pointer.get('acquire_site_id') != proof['acquire_site_id']):
                    continue
                body = bodies.get((event['function_id'], event['module_id']), {})
                accesses = [access for access in body.get('pointer_flow', {}).get('accesses', [])
                            if access['site']['access_site_id'] == event['site']]
                if len(accesses) != 1:
                    raise ValueError('SUMMARY_REVIEW_ACCESS_INTERFACE_AMBIGUOUS')
                access = accesses[0]
                locations = access['site'].get('debug_locations', [])
                if not locations or not access.get('scalar_width') or pointer.get('offset') is None:
                    raise ValueError('SUMMARY_REVIEW_SOURCE_OR_SCALAR_TYPE_UNAVAILABLE')
                source = locations[0]
                location = make_id('SUMMARY_SOURCE_LOCATION', executions['analysis_run_id'], source)
                entities[location] = dict(source, checksum_kind=source.get('source_checksum_kind'),
                                          checksum=source.get('source_checksum'))
                field = make_id('FIELD', proof['resource_id'], pointer['offset'], event['access_bytes'])
                entities[field] = dict(width=access['scalar_width'])
                identifier = make_id('SUMMARY_REVIEW_ACCESS', row['candidate_id'], event['instance_site_id'])
                selected[identifier] = dict(analysis_run_id=executions['analysis_run_id'], access_event_id=identifier,
                                            resource_id=proof['resource_id'], acquire_id=proof['acquire_id'],
                                            access_site_id=event['site'], function_id=event['function_id'],
                                            module_id=event['module_id'], source_location_id=location, field_id=field,
                                            operation=event['operation'], access_bytes=event['access_bytes'],
                                            execution_context='UNKNOWN', cpu_selector='CURRENT_AT_ACQUIRE',
                                            call_path_id=make_id('SUMMARY_REVIEW_CALL_PATH', root['function_id'], event['call_sites']),
                                            call_sites=event['call_sites'])
                if len(selected) > limit:
                    raise ValueError('SUMMARY_REVIEW_ACCESS_BUDGET')
    if not selected:
        raise ValueError('SUMMARY_REVIEW_COMPLETE_ACQUIRE_USE_PATH_REQUIRED')
    return [selected[key] for key in sorted(selected)]
