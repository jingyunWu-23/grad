"""NAPI 注册、线程参数和间接读取的有限静态角色链，不认证运行时对象身份。"""
from percpu.ack_source_audit import ControlGraph, argument, sites
from percpu.network_lifecycle import source_function


NAPI_TYPE = 'struct.napi_struct'


def parameter(index):
    """参数身份只在所属函数帧内有效，跨帧须有显式传参边。"""
    return dict(kind='PARAMETER', index=index)


def passes(call, index, value):
    """要求传入未偏移对象；仅有同名参数或未知地址不能建立边。"""
    try:
        item = argument(call, index)
    except ValueError:
        return False
    raw = item.get('raw_address', {})
    return item.get('value') == value and raw.get('base') == value and raw.get('byte_offset') == 0


def callback_slot(function):
    """间接调用目标须来自同一 NAPI 对象的 typed 字段读取并传回该对象。"""
    graph = ControlGraph(function)
    matches = []
    for load in sites(function, 'LOAD'):
        if load.get('object_type') != NAPI_TYPE or load.get('object') != parameter(0):
            continue
        if type(load.get('offset')) is not int or not load.get('result'):
            continue
        for call in sites(function, 'CALL'):
            if call.get('target') == load['result'] and passes(call, 0, parameter(0)) and graph.precedes(load, call):
                matches.append(dict(load=load, call=call, offset=load['offset']))
    if len(matches) != 1:
        raise ValueError('NAPI_CALLBACK_SLOT_NOT_UNIQUE')
    return matches[0]


def registration_worker(function, offset):
    """字段写入必须支配线程创建，线程入口与 data 参数必须显式可见。"""
    graph = ControlGraph(function)
    writes = [step for step in sites(function, 'WRITE') if step.get('object_type') == NAPI_TYPE
              and step.get('object') == parameter(1) and step.get('offset') == offset
              and step.get('bytes') == 8 and step.get('value') == parameter(2)]
    calls = [step for step in sites(function, 'CALL') if step.get('target') == dict(kind='FUNCTION', name='kthread_create_on_node', local=False)
             and passes(step, 1, parameter(1))]
    matches = []
    for write in writes:
        for call in calls:
            entry = argument(call, 0).get('value', {})
            if entry.get('kind') == 'FUNCTION' and entry.get('local') is True and graph.precedes(write, call):
                matches.append(dict(write=write, worker_create=call, entry=entry,
                                    necessary_guards=graph.guards(call['block_index'])))
    if len(matches) != 1:
        raise ValueError('NAPI_REGISTRATION_WORKER_NOT_UNIQUE')
    return matches[0]


def forward_calls(function, target):
    """只接受同模块直接函数且原对象不偏移的转发，保留调用条件。"""
    graph = ControlGraph(function)
    return [dict(call=call, necessary_guards=graph.guards(call['block_index']))
            for call in sites(function, 'CALL') if call.get('target') == dict(kind='FUNCTION', name=target, local=True)
            and call.get('defined') is True and passes(call, 0, parameter(0))]


def audit_napi_objects(events, source):
    """连接已校验源码中的角色链，显式保留覆盖、激活、并发和释放义务。"""
    functions = [item for item in events if item.get('kind') == 'function']
    report = dict(verdict='Unknown', chains=[], registrations=[], lifecycle=[],
                  runtime_instance_equal_proven=False, no_overwrite_proven=False,
                  continuous_bh_protection_proven=False, final_release_proven=False)

    def unique(name, module=None):
        """本地函数按模块解析，重复或缺失函数不能用名字猜测绑定。"""
        matches = [item for item in functions if item.get('function') == name
                   and (module is None or item.get('module_id') == module)]
        if len(matches) != 1:
            raise ValueError('NAPI_FUNCTION_MISSING_OR_AMBIGUOUS:' + name)
        function = matches[0]
        binding = source_function(function, source)
        return function, binding

    try:
        poll, poll_source = unique('__napi_poll')
        module = poll['module_id']
        slot = callback_slot(poll)
        registration, registration_source = unique('netif_napi_add_weight_locked', module)
        worker = registration_worker(registration, slot['offset'])
        thread, thread_source = unique(worker['entry']['name'], module)
        loop, loop_source = unique('napi_threaded_poll_loop', module)
        thread_edges = forward_calls(thread, loop['function'])
        poll_edges = forward_calls(loop, poll['function'])
        if not thread_edges or not poll_edges:
            raise ValueError('NAPI_OBJECT_FORWARDING_MISSING')
        publications = [step for step in sites(registration, 'WRITE') if step.get('object_type') == NAPI_TYPE
                        and step.get('object') == parameter(1) and step.get('bytes') == 8
                        and worker['worker_create'].get('result') is not None
                        and step.get('value') == worker['worker_create']['result']
                        and ControlGraph(registration).precedes(worker['worker_create'], step)]
        report['chains'].append(dict(thread_publications=publications, result='STATIC_PARAMETER_AND_FIELD_ROLE_CHAIN',
            source_bindings=[registration_source, thread_source, loop_source, poll_source],
            registration=worker, thread_to_loop=thread_edges, loop_to_poll=poll_edges, callback_slot=slot,
            scope='CONDITIONAL_CALL_FRAME_MAPPING_NOT_CROSS_ENTRY_INSTANCE_EQUALITY'))
        for function in functions:
            calls = [call for call in sites(function, 'CALL') if call.get('target') == dict(kind='FUNCTION', name=registration['function'], local=False)]
            for call in calls:
                binding = source_function(function, source)
                value = argument(call, 2).get('value', {})
                target_source = None
                if value.get('kind') == 'FUNCTION' and value.get('local') is True:
                    target, target_source = unique(value['name'], function['module_id'])
                report['registrations'].append(dict(source=binding, call=call, callback=value,
                    callback_source=target_source,
                    callback_calls=sites(target, 'CALL') if target_source else [],
                    complete_callback_effects=False, complete_runtime_target_set=False))
        for name in ('napi_disable_locked', '__netif_napi_del_locked'):
            function, binding = unique(name, module)
            stops = []
            graph = ControlGraph(function)
            for load in sites(function, 'LOAD'):
                if load.get('object_type') != NAPI_TYPE or load.get('object') != parameter(0):
                    continue
                if not any(write.get('offset') == load.get('offset') for write in publications):
                    continue
                for call in sites(function, 'CALL'):
                    if call.get('target') != dict(kind='FUNCTION', name='kthread_stop', local=False):
                        continue
                    if not load.get('result') or not passes(call, 0, load['result']) or not graph.precedes(load, call):
                        continue
                    clears = [write for write in sites(function, 'WRITE') if write.get('object_type') == NAPI_TYPE
                              and write.get('object') == parameter(0) and write.get('offset') == load['offset']
                              and write.get('bytes') == 8 and write.get('value') == dict(kind='NULL')
                              and graph.precedes(call, write)]
                    stops.append(dict(load=load, stop_call=call, subsequent_clears=clears,
                        necessary_guards=graph.guards(call['block_index']),
                        same_field_role_as_publication=True, same_runtime_thread_proven=False))
            report['lifecycle'].append(dict(thread_stop_roles=stops, function=name, source=binding, calls=sites(function, 'CALL'),
                pointer_reads=sites(function, 'LOAD'), pointer_writes=sites(function, 'WRITE'),
                ordering_scope='INTRA_FUNCTION_NORMAL_CFG', global_quiescence_proven=False))
    except (ValueError, KeyError, TypeError, OSError) as error:
        report['reason'] = str(error)
    return report
