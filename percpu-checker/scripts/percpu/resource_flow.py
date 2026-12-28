"""把扫描器来源链中的值和静态调用上下文绑定到当前索引身份。"""
from percpu.identity import make_id


def bind_resource_flow(event, catalog, digest, source):
    """全局槽位按链接身份共享，局部值按模块、函数与调用栈隔离。"""
    def site(reference):
        """以真实指令坐标生成站点身份，不使用裸函数名称连接证据。"""
        function = catalog.symbol('FUNCTION', reference['function'],
                                  reference['function_linkage'], source)
        reference['function_id'] = function
        reference['access_site_id'] = catalog.access_site(
            digest, function, reference['block_index'], reference['instruction_index'])
        return reference['access_site_id']

    def value(reference):
        """把同一被调函数在不同调用栈中的 SSA 值分开。"""
        kind = reference['value_kind']
        if kind in ('RESOURCE', 'GLOBAL'):
            identifier = catalog.symbol('RESOURCE' if kind == 'RESOURCE' else 'FLOW_GLOBAL',
                                        reference['symbol'], reference['linkage'], source)
        else:
            contexts = [site(item) for item in reference['call_context']]
            if kind == 'INSTRUCTION':
                key = site(reference)
            elif kind == 'ARGUMENT':
                reference['function_id'] = catalog.symbol(
                    'FUNCTION', reference['function'], reference['function_linkage'], source)
                key = [reference['function_id'], reference['argument_index']]
            else:
                key = reference['operand_ir']
            identifier = make_id('FLOW_VALUE', catalog.run_id, digest, kind, key, contexts)
        reference['value_id'] = identifier
        return identifier

    interface = event.get('pointer_flow')
    if interface is not None:
        interface['module_id'] = event['module_id']
        for region in interface.get('protocol_regions', []):
            value(region['sequence_base'])
            for step in region['steps']:
                site(step['site'])
        for reference in interface['values'] + interface['parameters']:
            value(reference)
        for transfer in interface['transfers']:
            value(transfer['source'])
            value(transfer['target'])
            if 'site' in transfer:
                site(transfer['site'])
        for call in interface['calls']:
            site(call['site'])
            call['callee_id'] = catalog.symbol('FUNCTION', call['callee'], call['callee_linkage'], source)
            for argument in call['arguments']:
                value(argument['value'])
            if 'result' in call:
                value(call['result'])
        for returned in interface['returns']:
            site(returned['site'])
            value(returned['value'])
        for access in interface['accesses']:
            site(access['site'])
            value(access['pointer'])
            if 'stored_value' in access:
                value(access['stored_value'])
        for path in interface.get('execution_paths', []):
            for step in path['steps']:
                site(step['site'])
                for key in ('result', 'phi_source'):
                    if key in step:
                        value(step[key])
        for diagnostic in interface['gaps']:
            site(diagnostic['site'])
    for step in event.get('resource_flow', []):
        step['source_value_id'] = value(step['source'])
        step['target_value_id'] = value(step['target'])
        if step.get('private_slot'):
            slot = step['private_slot']
            root_id = value(slot['root'])
            slot['slot_id'] = make_id('FRG_PRIVATE_SLOT', root_id, slot['byte_offset'], slot['width_bytes'])
        if 'site' in step:
            site(step['site'])
    if 'pointer_value' in event:
        event['pointer_value_id'] = value(event['pointer_value'])
    if 'slot_read_value' in event:
        event['slot_read_value_id'] = value(event['slot_read_value'])
    if 'slot_symbol' in event:
        event['slot_global_id'] = catalog.symbol(
            'FLOW_GLOBAL', event['slot_symbol'], event['slot_linkage'], source)
        event['slot_id'] = make_id('FRG_SLOT', event['slot_global_id'],
                                  event['slot_byte_offset'], event['slot_width_bytes'])
    if event['kind'] == 'resource_address_uses':
        event['root_value_id'] = value(event['root_value'])
        if event.get('allocation_root'):
            event['allocation_id'] = make_id('ALLOCATION_SITE', event['root_value']['access_site_id'])
        for use in event['uses']:
            use['address_value_id'] = value(use['address_value'])
            if use.get('site'):
                site(use['site'])
            for name in ('owner', 'destination'):
                if name in use:
                    use[name + '_id'] = value(use[name])
            if use.get('callee'):
                use['callee_id'] = catalog.symbol('FUNCTION', use['callee'], use['callee_linkage'], source)
            use['use_id'] = make_id('ADDRESS_USE', event['root_value_id'], use)
        event['audit_id'] = make_id('ADDRESS_USE_AUDIT', catalog.run_id, digest, event)
