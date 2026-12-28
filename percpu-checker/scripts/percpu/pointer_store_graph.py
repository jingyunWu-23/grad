"""把既有函数指针接口中的存储模板及实际调用绑定接入 FRG，不认证到达写入或动态代次。"""
from collections import defaultdict

from percpu.identity import make_id


def add_pointer_store_graph(events, node, edge, gap):
    """普通对象字段也应保存值流；不同静态调用分别实例化，不能通过共享形参节点混流。"""
    functions = [event for event in events if event['kind'] == 'function' and event.get('pointer_flow')]
    definitions = defaultdict(list)
    for function in functions:
        definitions[function['function_id']].append(function)

    def emit_body(function, call_site=None, arguments=None):
        """观测写入边只表明可能执行该赋值，绝不生成 store→load 的到达结论。"""
        interface = function['pointer_flow']
        stores = [access for access in interface['accesses'] if access['operation'] == 'write' and access.get('stored_value') and access.get('pointer_store') is True]
        if any(access.get('stored_value') and 'pointer_store' not in access for access in interface['accesses']):
            gap('POINTER_STORE_TYPE_TAG_NOT_EXPORTED', dict(function_id=function['function_id'], module_id=function['module_id']))
        if not stores:
            return
        if len(stores) > 128 or len(interface['transfers']) > 256:
            gap('POINTER_STORE_GRAPH_BODY_BUDGET', dict(function_id=function['function_id'], module_id=function['module_id']))
            return

        def reference(value):
            """全局身份共享，调用内局部 SSA 用调用点隔离；形参只代入该调用的实际值。"""
            if call_site is not None and value['value_kind'] == 'ARGUMENT' and value['argument_index'] in arguments:
                actual = reference_actual(arguments[value['argument_index']])
                identifier = make_id('FRG_CALL_PARAMETER_INSTANCE', call_site, function['function_id'], value['argument_index'])
                node(identifier, 'CALL_PARAMETER_INSTANCE', callee_id=function['function_id'], argument_index=value['argument_index'],
                     call_site_id=call_site, scope='THIS_STATIC_CALL_ONLY_NOT_CROSS_INVOCATION_OBJECT')
                edge(actual, identifier, 'ACTUAL_ADDRESS_TO_CALL_PARAMETER', dict(function_id=function['function_id'], module_id=function['module_id'],
                     call_site_id=call_site, argument_index=value['argument_index'], scope='EXPLICIT_ACTUAL_ARGUMENT_BINDING'))
                return identifier
            if call_site is None or value['value_kind'] in ('GLOBAL', 'RESOURCE'):
                return reference_actual(value)
            identifier = make_id('CALL_FRAME_POINTER_VALUE', call_site, value['value_id'])
            node(identifier, 'CALL_FRAME_POINTER_VALUE', template_value_id=value['value_id'], call_site_id=call_site,
                 scope='STATIC_CALL_FRAME_NOT_DYNAMIC_ALLOCATION_GENERATION')
            return identifier

        def reference_actual(value):
            """保留现有 catalog 身份，不为同一全局对象另建名字空间。"""
            kind = 'RESOURCE' if value['value_kind'] == 'RESOURCE' else 'GLOBAL_OBJECT' if value['value_kind'] == 'GLOBAL' else 'POINTER_VALUE'
            node(value['value_id'], kind, value=value)
            return value['value_id']

        for transfer in interface['transfers']:
            evidence = dict(function_id=function['function_id'], module_id=function['module_id'], transfer=transfer,
                call_site_id=call_site, scope='CALL_FRAME_POINTER_TEMPLATE' if call_site else 'FUNCTION_POINTER_TEMPLATE')
            edge(reference(transfer['source']), reference(transfer['target']), 'POINTER_INTERFACE_' + transfer['relation'], evidence)
        for access in stores:
            location = reference(access['pointer'])
            slot = node(make_id('SYMBOLIC_POINTER_STORE_SLOT', location, access['access_bytes']), 'SYMBOLIC_POINTER_STORE_SLOT',
                        pointer_value_id=location, width_bytes=access['access_bytes'])
            evidence = dict(function_id=function['function_id'], module_id=function['module_id'], access=access,
                call_site_id=call_site, scope='OBSERVED_POINTER_STORE_NOT_REACHING_WRITE')
            edge(location, slot, 'POINTER_STORE_LOCATION', evidence)
            edge(reference(access['stored_value']), slot, 'POINTER_STORE_OBSERVATION', evidence)

    for function in functions:
        emit_body(function)
        for call in function['pointer_flow']['calls']:
            candidates = definitions[call['callee_id']]
            local = [body for body in candidates if body['module_id'] == function['module_id']]
            choices = local if call.get('callee_defined') and local else candidates
            if len(choices) == 1:
                emit_body(choices[0], call['site']['access_site_id'], {argument['index']: argument['value'] for argument in call['arguments']})
