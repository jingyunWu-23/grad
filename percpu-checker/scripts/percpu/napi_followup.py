"""继续有限 BH 调用展开与释放协议核对，不将局部顺序当作跨入口生命周期证明。"""
from percpu.ack_source_audit import ControlGraph, argument, sites
from percpu.field_effects import exact_read_only_movl, exact_write_movl
from percpu.napi_objects import parameter, passes, audit_napi_objects
from percpu.network_lifecycle import source_function


def callback_bh_review(functions, field_writes, source, module):
    """每个真实函数常量展开一层同模块被调体，预算外和未知调用继续列为义务。"""
    targets = []
    for write in field_writes:
        value = write.get('value', {})
        matches = [item for item in functions if item['module_id'] == module and item.get('function') == value.get('name')
                   and value.get('kind') == 'FUNCTION' and value.get('local') is True]
        if len(matches) != 1:
            raise ValueError('FOLLOWUP_CALLBACK_NOT_UNIQUE')
        function = matches[0]
        binding = source_function(function, source)
        ControlGraph(function)
        calls = sites(function, 'CALL')
        expanded = []
        pending = []
        for call in calls:
            candidates = [item for item in functions if item['module_id'] == module
                          and item.get('function') == call.get('target', {}).get('name')
                          and call.get('target', {}).get('kind') == 'FUNCTION' and call.get('defined') is True]
            if len(candidates) != 1 or len(expanded) >= 16:
                pending.append(call)
                continue
            callee = candidates[0]
            callee_source = source_function(callee, source)
            if callee.get('callback_flow', {}).get('status') != 'EXPORTED':
                pending.append(call)
                continue
            nested = sites(callee, 'CALL')
            expanded.append(dict(call=call, function=callee['function'], source=callee_source,
                pointer_arguments=call.get('pointer_arguments', []), calls=nested,
                exact_read_only_instructions=[item for item in nested if exact_read_only_movl(item, True)],
                precise_writes=[item for item in nested if exact_write_movl(item, True)],
                counter_operand_observations=[item for item in nested if any(
                    entry.get('raw_address', {}).get('base') == dict(kind='LOCAL_SSA', operand='@__preempt_count')
                    for entry in item.get('pointer_arguments', []))],
                complete_bh_effect_summary=False))
        targets.append(dict(function=function['function'], source=binding, root_calls=calls,
            expanded_direct_callees=expanded, unresolved_root_calls=pending, complete_bh_effects_proven=False))
    return dict(targets=targets, depth=1, callee_budget_per_target=16,
                complete_runtime_target_set_proven=False, continuous_bh_protection_proven=False, verdict='Unknown')


def release_protocol_review(events, functions, source, layout, module):
    """连接停用、线程停止、取消和释放角色；明确保留注销到驱动关闭的未知边。"""
    result = dict(final_release_proven=False, same_allocation_generation_proven=False,
                  unregister_to_close_edge_proven=False, prevents_future_requeue_proven=False, verdict='Unknown')

    def bound(name, expected_module=None):
        """同名定义歧义必须拒绝，源码校验不能用调用者文件代替。"""
        matches = [item for item in functions if item.get('function') == name
                   and (expected_module is None or item['module_id'] == expected_module)]
        if len(matches) != 1:
            raise ValueError('FOLLOWUP_FUNCTION_NOT_UNIQUE:' + name)
        function = matches[0]
        return function, source_function(function, source)

    close, close_source = bound('e1000e_close', module)
    disable, disable_source = bound('napi_disable')
    locked, locked_source = bound('napi_disable_locked', disable['module_id'])
    remove, remove_source = bound('e1000_remove', module)
    expected = layout['private_offset'] + layout['adapter_napi_offset']
    close_calls = [call for call in sites(close, 'CALL', 'napi_disable') if
        argument(call, 0).get('raw_address', {}).get('base') == parameter(0)
        and argument(call, 0)['raw_address'].get('byte_offset') == expected]
    disable_calls = [call for call in sites(disable, 'CALL', 'napi_disable_locked') if passes(call, 0, parameter(0))]
    if len(close_calls) != 1 or len(disable_calls) != 1:
        raise ValueError('FOLLOWUP_CLOSE_DISABLE_MAPPING_UNRESOLVED')
    graph = ControlGraph(remove)
    frees = sites(remove, 'CALL', 'free_netdev')
    unregisters = sites(remove, 'CALL', 'unregister_netdev')
    if len(frees) != 1 or len(unregisters) != 1:
        raise ValueError('FOLLOWUP_REMOVE_RELEASE_NOT_UNIQUE')
    address = argument(frees[0], 0).get('raw_address', {})
    other = argument(unregisters[0], 0).get('raw_address', {})
    if address.get('base') != other.get('base') or address.get('byte_offset') != 0 or other.get('byte_offset') != 0:
        raise ValueError('FOLLOWUP_REMOVE_NETDEV_IDENTITY_UNRESOLVED')
    cancels = [call for call in sites(remove, 'CALL', 'cancel_work_sync') if
        argument(call, 0).get('raw_address', {}).get('base') == address['base']
        and argument(call, 0)['raw_address'].get('byte_offset') == layout['private_offset'] + 120]
    if len(cancels) != 1 or not graph.precedes(cancels[0], unregisters[0]) or not graph.precedes(unregisters[0], frees[0]):
        raise ValueError('FOLLOWUP_CANCEL_RELEASE_ORDER_UNKNOWN')
    objects = audit_napi_objects(events, source)
    deletions = [item for item in objects['lifecycle'] if item['function'] == '__netif_napi_del_locked']
    if len(deletions) != 1 or not deletions[0]['thread_stop_roles']:
        raise ValueError('FOLLOWUP_THREAD_STOP_FIELD_BINDING_MISSING')
    result.update(source_bindings=[close_source, disable_source, locked_source, remove_source],
        close_to_disable=close_calls[0], disable_to_locked=disable_calls[0],
        disable_calls_requiring_semantics=sites(locked, 'CALL'),
        cancellation=cancels[0], unregister=unregisters[0], free_netdev=frees[0],
        cancel_precedes_unregister_precedes_free=True, thread_stop_roles=deletions[0]['thread_stop_roles'],
        missing=['UNREGISTER_TO_NDO_STOP_RECEIVER_BINDING', 'SAME_NAPI_AND_WORK_INSTANCE_ACROSS_ENTRIES',
                 'NO_REQUEUE_AFTER_CANCELLATION', 'FINAL_USE_AND_ALLOCATION_GENERATION'])
    return result
