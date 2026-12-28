"""反向核对未受局部守卫覆盖的入口，回调注册和串行化记录不替代实际停用证明。"""
from collections import defaultdict

from percpu.ack_source_audit import ControlGraph, argument, sites
from percpu.caller_conditions import CallerConditions
from percpu.network_lifecycle import source_function


SYNC_NAMES = {'rtnl_lock', 'rtnl_unlock', '_raw_spin_lock', '_raw_spin_unlock', 'synchronize_irq',
              'free_irq', 'napi_disable', 'cancel_work_sync', 'netif_tx_disable'}


def descriptor_role(function, probe, allocation):
    """静态回调表必须有真实构造写入；只认证条件角色，不假设表一直未变。"""
    graph = ControlGraph(probe)
    roles = []
    for slot in function.get('object_callbacks', []):
        if slot.get('kind') != 'SLOT_WRITE' or slot.get('constant_descriptor') is not True:
            continue
        if slot.get('target') != function['function'] or slot.get('type') != 'struct.net_device_ops':
            continue
        name = slot.get('object', {}).get('name')
        if slot.get('object', {}).get('kind') != 'GLOBAL_DESCRIPTOR' or not name:
            continue
        for write in sites(probe, 'WRITE'):
            raw = write.get('raw_address', {})
            if raw.get('base') != allocation['result'] or write.get('raw_bytes') != 8:
                continue
            if write.get('raw_value') != dict(kind='LOCAL_SSA', operand='@' + name):
                continue
            if graph.precedes(allocation, write):
                roles.append(dict(descriptor=slot, publication=write,
                    callback_runtime_instance_proven=False, descriptor_no_overwrite_proven=False))
    return roles


def audit_upstream_shutdown(events, source, layout, shutdown, depth=3, paths=8):
    """有限直接调用者与注册角色并列保存；缺间接边不能解释为无调用者。"""
    report = dict(verdict='Unknown', producers=[], depth=depth, path_limit=paths,
        upstream_deactivation_proven=False, complete_caller_coverage_proven=False,
        cross_entry_instance_equal_proven=False, prevents_future_requeue_proven=False)
    try:
        definitions = [item for item in events if item.get('kind') == 'function']
        candidates = defaultdict(list)
        for item in definitions:
            candidates[item['function_id'], item['module_id']].append(item)
        catalog = {key: items[0] for key, items in candidates.items() if len(items) == 1}
        caller_analysis = CallerConditions(events, None, depth=depth, paths=paths)
        probe_id = layout['allocation']['function_id'], layout['allocation']['module_id']
        probe = catalog[probe_id]
        bindings = [source_function(probe, source)]
        for producer in shutdown['producers']:
            if not producer['reset_layout_candidate'] or producer['local_down_clear_guards']:
                continue
            call = producer['call']
            key = call['function_id'], call['module_id']
            function = catalog[key]
            bindings.append(source_function(function, source))
            traces, truncated = caller_analysis.traces(key)
            records = []
            for edges, gaps in traces:
                frames = []
                for edge in edges:
                    parent = catalog.get((edge['function_id'], edge['module_id']))
                    if parent is None:
                        gaps = gaps + ['CALLER_DEFINITION_NOT_UNIQUE_OR_MISSING']
                        continue
                    binding = source_function(parent, source)
                    bindings.append(binding)
                    try:
                        graph = ControlGraph(parent)
                        guards = graph.guards(edge['block_index'])
                        prefix = [step for step in sites(parent, 'CALL') if step.get('target', {}).get('name') in SYNC_NAMES
                                  and graph.precedes(step, edge)]
                        reason = None
                    except ValueError as error:
                        guards = []
                        prefix = []
                        reason = str(error)
                    frames.append(dict(edge=edge, source=binding, necessary_guards=guards,
                        observed_prefix_sync_calls=prefix, cfg_gap=reason, lock_held_at_call_proven=False))
                records.append(dict(frames=frames, coverage_gaps=gaps,
                    indirect_or_framework_entry_coverage_proven=False))
            registrations = []
            for registration in events:
                if registration.get('kind') != 'entry_registration' or registration.get('entry_function') != function['function']:
                    continue
                if registration.get('module_id') != function['module_id']:
                    continue
                owner = catalog.get((registration['function_id'], registration['module_id']))
                if owner is None:
                    continue
                for site in sites(owner, 'CALL', 'request_threaded_irq'):
                    if site['block_index'] != registration['block_index'] or site['instruction_index'] != registration['instruction_index']:
                        continue
                    callback = argument(site, 1).get('value', {})
                    if callback != dict(kind='FUNCTION', name=function['function'], local=True):
                        continue
                    registrations.append(dict(registration=registration, call=site,
                        dev_id_argument=argument(site, 5), handler_data_parameter=1,
                        source=source_function(owner, source), same_runtime_irq_instance_proven=False))
            report['producers'].append(dict(function=function['function'], queue_call=call,
                caller_paths=records, path_budget_exceeded=truncated, irq_registration_roles=registrations,
                descriptor_roles=descriptor_role(function, probe, layout['allocation']),
                upstream_protection_proven=False))
        module = probe['module_id']
        closes = [item for item in definitions if item['module_id'] == module and item['function'] == 'e1000e_close']
        if len(closes) != 1:
            raise ValueError('UPSTREAM_CLOSE_NOT_UNIQUE')
        close = closes[0]
        bindings.append(source_function(close, source))
        graph = ControlGraph(close)
        stops = sites(close, 'CALL', 'free_irq')
        report.update(source_bindings=bindings, close_descriptor_roles=descriptor_role(close, probe, layout['allocation']),
            irq_stop_roles=[dict(call=call, dev_id_argument=argument(call, 1), necessary_guards=graph.guards(call['block_index'])) for call in stops],
            missing=['UNREGISTER_TO_CLOSE_OBJECT_AND_CALL_EDGE', 'IRQ_INACTIVE_BEFORE_RESET_CANCEL',
                     'TX_TIMEOUT_UPSTREAM_STOP_AND_SERIALIZATION', 'DIRECT_CALL_GUARD_TO_ENQUEUE_INTERLEAVING'])
    except (ValueError, KeyError, TypeError, OSError) as error:
        report['reason'] = str(error)
    return report
