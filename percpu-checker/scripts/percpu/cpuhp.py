"""固定 CPUHP 状态的成功单实例转换；动态状态/回滚不猜测时序。"""
from percpu.identity import make_id
from percpu.replay import digest_file

SOURCE_FILES = (
    'include/linux/cpuhotplug.h',
    'kernel/cpu.c',
    'Documentation/core-api/cpu_hotplug.rst'
)
REMOVAL_CONTRACT = 'SINGLE_STATE_REMOVE_DRAINS_AND_DISALLOWS_OLD_CALLBACKS_V1'


def source_hashes(root):
    """绑定 CPUHP 状态声明、实现和文档的内容摘要。"""
    return {name:digest_file(root / name) for name in SOURCE_FILES}


def catalog_id(model):
    """将状态值、配置、源码及移除契约共同纳入目录身份。"""
    parts = [
        model['state_values'],
        model['config_hash'],
        model['source_hashes'],
        model.get('config_features')
    ]
    if model.get('removal_contract'):
        parts.append(model['removal_contract'])
    return make_id('CPUHP_CATALOG', *parts)


class HotplugError(ValueError):
    """表示超出固定成功单实例热插拔契约的输入或时序缺口。"""
    pass


def hotplug_order(indexed, scenario, catalog, prepared_traces=None, defer_returns=False):
    """核验固定状态和回调实例，只为证据完整的成功转换生成偏序边。"""
    operations = scenario.get('hotplug_operations', [])
    if not operations:
        return [], []
    if not catalog or catalog.get('model_version') != 'CPUHP_FIXED_STATES_V1' or catalog.get('catalog_id') != catalog_id(catalog):
        raise HotplugError('CPUHP_CATALOG_UNAVAILABLE_OR_INVALID')
    invocations = {item['invocation_id']:item for item in scenario['invocations']}
    modules = {e['module_id']:e for e in indexed if e['kind'] == 'module' and e['analysis_run_id'] == scenario['analysis_run_id']}
    states = catalog['state_values']
    if any(catalog.get(
        'config_features',
        {}
    ).get(name) != 'y' for name in ('CONFIG_SMP', 'CONFIG_HOTPLUG_CPU')):
        raise HotplugError('CPUHP_CONFIG_NOT_SUPPORTED')
    offline, online = states['CPUHP_OFFLINE'], states['CPUHP_ONLINE']
    dynamic = [(
        states[name],
        states[name + '_END']
    ) for name in ('CPUHP_BP_PREPARE_DYN', 'CPUHP_AP_ONLINE_DYN')]
    edges, bound, seen_operations, seen_callbacks, seen_cpus = [], [], set(), set(), set()
    for operation in operations:
        identifier = operation['operation_id']
        direction = operation['direction']
        if identifier in seen_operations or not isinstance(identifier, str) or not identifier or \
                direction not in (
                    'ONLINE',
                    'OFFLINE'
                ) or operation.get('mode') != 'SUCCESSFUL_SINGLE_INSTANCE_TRANSITION' or \
                operation.get('registration_state') != 'ACTIVE_UNCHANGED' or not operation.get('evidence') or \
                type(operation.get('cpu')) is not int or operation['cpu'] < 0:
            raise HotplugError('CPUHP_OPERATION_SCOPE_NOT_SUPPORTED')
        seen_operations.add(identifier)
        if operation['cpu'] in seen_cpus:
            raise HotplugError('MULTIPLE_TRANSITIONS_PER_CPU_NOT_SUPPORTED')
        seen_cpus.add(operation['cpu'])
        start, end = operation['start_state'], operation['end_state']
        if type(start) is not int or type(end) is not int or not offline <= min(
            start,
            end
        ) < max(start, end) <= online or \
                (direction == 'ONLINE') != (start < end):
            raise HotplugError('CPUHP_TRANSITION_BOUNDS_INVALID')
        callbacks = []
        for binding in operation['callbacks']:
            invocation_id = binding['invocation_id']
            if invocation_id in seen_callbacks or invocation_id not in invocations:
                raise HotplugError('CPUHP_CALLBACK_INVOCATION_INVALID')
            seen_callbacks.add(invocation_id)
            invocation = invocations[invocation_id]
            module = modules.get(invocation['module_id'], {})
            if module.get('config_hash') != catalog['config_hash'] or module.get('cpuhp_sources') != catalog['source_hashes']:
                raise HotplugError('CPUHP_CATALOG_INPUT_SNAPSHOT_MISMATCH')
            role = 'STARTUP' if direction == 'ONLINE' else 'TEARDOWN'
            registrations = [e for e in indexed if e['kind'] == 'cpuhp_registration' and
                             e['analysis_run_id'] == scenario['analysis_run_id'] and e['access_site_id'] == binding['registration_site_id'] and
                             e['callback_role'] == role and e['entry_function_id'] == invocation['function_id']]
            if len(registrations) != 1:
                raise HotplugError('CPUHP_REGISTRATION_REFERENCE_AMBIGUOUS_OR_MISSING')
            registration = registrations[0]
            registration_module = modules.get(registration['module_id'], {})
            if registration_module.get('config_hash') != catalog['config_hash'] or registration_module.get('cpuhp_sources') != catalog['source_hashes']:
                raise HotplugError('CPUHP_REGISTRATION_SNAPSHOT_MISMATCH')
            state = registration.get('requested_state')
            if registration.get('registration_identity') != 'KERNEL_CPUHP_API' or registration.get('multi_instance') is not False:
                raise HotplugError('CPUHP_REGISTRATION_KIND_NOT_SUPPORTED')
            if registration.get('callback_signature') != 'INT32_CPU_SINGLE':
                raise HotplugError('CPUHP_CALLBACK_SIGNATURE_NOT_SUPPORTED')
            definitions = [e for e in indexed if e['kind'] == 'function' and e['function_id'] == invocation['function_id'] and
                           e['module_id'] == invocation['module_id'] and e['analysis_run_id'] == scenario['analysis_run_id']]
            trace = (prepared_traces or {}).get(
                invocation_id,
                definitions[0].get('lifetime_trace', {}) if len(definitions) == 1 else {}
            )
            if len(definitions) != 1 or (trace.get('return_integer') != 0 and
                    not (defer_returns and trace.get('model_version') == 'FINITE_LIFETIME_PATHS_V2')):
                raise HotplugError('CPUHP_SUCCESSFUL_CALLBACK_RETURN_NOT_PROVEN')
            if type(state) is not int or state not in states.values() or not offline < state < online:
                raise HotplugError('CPUHP_FIXED_STATE_NOT_PROVEN')
            if any(left <= state <= right for left, right in dynamic):
                raise HotplugError('CPUHP_DYNAMIC_REQUEST_IS_NOT_EFFECTIVE_STATE')
            # cpuhp_next_state(): 上线先 ++state，下线先运行当前 state 再 --state。
            if not (start < state <= end if direction == 'ONLINE' else end < state <= start):
                raise HotplugError('CPUHP_CALLBACK_OUTSIDE_TRANSITION')
            phase = 'PREPARE_CONTROL_CPU' if state <= states['CPUHP_BRINGUP_CPU'] else \
                    'STARTING_TARGET_IRQ_DISABLED' if state <= states['CPUHP_AP_ONLINE'] else 'ONLINE_TARGET_CPU_THREAD'
            callbacks.append(dict(invocation_id=invocation_id, state=state, registration_site_id=registration['access_site_id'],
                                  callback_role=role, phase=phase))
        if not callbacks or len({item['state'] for item in callbacks}) != len(callbacks):
            raise HotplugError('CPUHP_EMPTY_OR_DUPLICATE_CALLBACK_STATE')
        callbacks.sort(key=lambda item:item['state'], reverse=direction == 'OFFLINE')
        for left, right in zip(callbacks, callbacks[1:]):
            edges.append(dict(before=left['invocation_id'], after=right['invocation_id'],
                              evidence='CPUHP_FIXED_STATE_' + direction, operation_id=identifier))
        preceding = operation.get('after_invocations', [])
        if any(name not in invocations for name in preceding):
            raise HotplugError('CPUHP_PHASE_REFERENCE_UNAVAILABLE')
        bound.append(dict(operation_id=identifier, cpu=operation['cpu'], direction=direction,
                          callbacks=callbacks, catalog_id=catalog['catalog_id'], after_invocations=preceding))
    return edges, bound
