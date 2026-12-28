"""私有动态状态 token/回调入口闭包的特定 Free→Use 顺序排除证据。"""
from percpu.cpuhp import catalog_id, REMOVAL_CONTRACT

PHASE = 'ONE_COMPLETED_INITIALIZER_NO_REREGISTRATION'


def matching_certificate(indexed, candidate, initializer):
    """按目标释放点、私有回调及初始化入口匹配唯一移除证书。"""
    target_functions = {e['access_site_id']:e.get('function_id') for e in indexed
                        if e['kind'] == 'lifetime_handle_use'}
    candidates = [e for e in indexed if e['kind'] == 'cpuhp_removal_certificate' and
                  e['access_site_id'] == candidate['free_id'] and e['registration_function_id'] == initializer['function_id'] and
                  e['module_id'] == initializer['module_id'] and
                  target_functions.get(candidate['use_id']) in {callback['function_id'] for callback in e['callbacks']}]
    return candidates[0] if len(candidates) == 1 else None


def verify_removal_certificate(indexed, scenario, catalog):
    """核对目标源码/配置及阶段假设，仅证明目标对顺序，不分类残余效应。"""
    if scenario.get('registration_phase_assumption') != PHASE or not scenario.get('removal_certificate_id') or scenario.get('hotplug_operations'):
        return None
    if any(item.get('integer_arguments') for item in scenario['invocations']):
        return None
    if not catalog or catalog.get('removal_contract') != REMOVAL_CONTRACT or catalog.get('catalog_id') != catalog_id(catalog):
        return None
    if any(catalog.get(
        'config_features',
        {}
    ).get(name) != 'y' for name in ('CONFIG_SMP', 'CONFIG_HOTPLUG_CPU')):
        return None
    matches = [e for e in indexed if e['kind'] == 'cpuhp_removal_certificate' and
             e['certificate_id'] == scenario['removal_certificate_id'] and e['analysis_run_id'] == scenario['analysis_run_id']]
    if len(matches) != 1:
        return None
    proof = matches[0]
    if proof.get('model_version') != 'CPUHP_DYNAMIC_TOKEN_REMOVE_V1' or not all(proof.get(key) for key in
          (
              'state_initial_zero',
              'state_storage_closed',
              'callbacks_confined',
              'published_active_paths',
              'checked_active_free_paths'
          )):
        return None
    dynamic = {catalog['state_values'][name] for name in (
        'CPUHP_BP_PREPARE_DYN',
        'CPUHP_AP_ONLINE_DYN'
    )}
    if proof['requested_state'] not in dynamic or not 0 < proof['requested_state'] < catalog['state_values']['CPUHP_ONLINE']:
        return None
    modules = {e['module_id']:e for e in indexed if e['kind'] == 'module' and e['analysis_run_id'] == scenario['analysis_run_id']}
    module = modules.get(proof['module_id'], {})
    if module.get('config_hash') != catalog['config_hash'] or module.get('cpuhp_sources') != catalog['source_hashes']:
        return None
    if not proof['remove_sites']:
        return None
    invocations = {e['invocation_id']:e for e in scenario['invocations']}
    pair = scenario.get('target_pair', {})
    if set(pair) != {'free', 'use'}:
        return None
    free, use = pair['free'], pair['use']
    if free['invocation_id'] not in invocations or use['invocation_id'] not in invocations:
        return None
    free_entry, use_entry = invocations[free['invocation_id']], invocations[use['invocation_id']]
    if free['access_site_id'] != proof['access_site_id'] or free_entry['function_id'] != proof['function_id'] or \
       free_entry['module_id'] != proof['module_id'] or use_entry['module_id'] != proof['module_id'] or \
       use_entry['function_id'] not in {e['function_id'] for e in proof['callbacks']}:
        return None
    if not any(e['kind'] == 'lifetime_handle_use' and e.get('access_site_id') == use['access_site_id'] and
               e['function_id'] == use_entry['function_id'] and e['module_id'] == use_entry['module_id'] for e in indexed):
        return None
    initializers = [entry for entry in scenario['invocations'] if entry['function_id'] == proof['registration_function_id'] and entry['module_id'] == proof['module_id']]
    if len(initializers) != 1:
        return None
    initialize = initializers[0]['invocation_id']
    edges = {key:set() for key in invocations}
    for edge in scenario.get('before', []):
        edges[edge['before']].add(edge['after'])
    pending = [initialize]
    reached = set()
    while pending:
        point = pending.pop()
        if point not in reached:
            reached.add(point)
            pending.extend(edges[point])
    if free['invocation_id'] not in reached or use['invocation_id'] not in reached or free['invocation_id'] == initialize or use['invocation_id'] == initialize:
        return None
    # 先有回调退出，再有 remove 返回，最后是目标 Free；不推导对象 MustAlias，也不忽略其他缺陷。
    return dict(result='UNSAT', verdict='Unknown', retain_candidate=False, reason='TARGET_PAIR_EXCLUDED_BY_CPUHP_REMOVAL_ORDER',
        scope='TARGET_PAIR_CALLBACK_REMOVAL_ORDER', object_relation='NOT_REQUIRED_FOR_ORDER_EXCLUSION',
        analysis_coverage='TARGET_PAIR_ORDER_ONLY', residual_effects='NOT_CLASSIFIED_BY_THIS_PROOF',
        certificate_id=proof['certificate_id'], certificate=proof, catalog_id=catalog['catalog_id'], target_pair=pair,
        derived_order=[dict(before=use['access_site_id'], after=point['access_site_id'], evidence='REGISTERED_CALLBACK_COMPLETES_BEFORE_REMOVE_RETURNS',
                            condition='matching removal site executes on the active-token Free path')
                       for point in proof['remove_sites']]+[
                      dict(before=point['access_site_id'], after=free['access_site_id'], evidence='ACTIVE_TOKEN_CFG_REMOVE_BEFORE_FREE',
                           condition='matching removal site executes on the active-token Free path')
                       for point in proof['remove_sites']],
        interpretation='target Free-before-Use pair excluded under checked token/removal protocol and supplied initialization phase',
        assumptions=['one completed private initializer, no unlisted registration/reinitialization or callback entry',
                     'normal single-instance dynamic registration/removal contracts from matching target source snapshot',
                     'private state storage and callback IR address-use confinement; normal IR control flow',
                     'specific root target pair only; other unknown effects and defects remain unclassified'])
