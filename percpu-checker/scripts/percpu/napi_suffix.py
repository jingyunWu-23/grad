"""按精确指令端点审计 NAPI 回调后区间；循环与未知调用不充当保护证明。"""
from percpu.ack_source_audit import ControlGraph, sites
from percpu.bh_prefix import audit_bh_prefix, integer_write
from percpu.network_lifecycle import source_function


def instruction_region(function, begin, end):
    """取开始写入之后到结束写入的普通 CFG 区间，端点之后不再遍历。"""
    graph = ControlGraph(function)
    nodes = {}
    edges = {}
    for number, block in graph.blocks.items():
        steps = block['steps']
        for position, step in enumerate(steps):
            key = (number, step['instruction_index'])
            if key in nodes:
                raise ValueError('NAPI_DUPLICATE_INSTRUCTION')
            nodes[key] = dict(step, block_index=number)
            if position + 1 < len(steps):
                edges[key] = [(number, steps[position + 1]['instruction_index'])]
            else:
                edges[key] = [(target, graph.blocks[target]['steps'][0]['instruction_index']) for target in graph.edges[number]]
    if len(nodes) > 4096 or begin not in nodes or end not in nodes or begin == end:
        raise ValueError('NAPI_REGION_INVALID_ENDPOINT_OR_BUDGET')
    edges[end] = []

    def closure(starts, links):
        """有限图闭包不枚举自旋循环的执行次数。"""
        pending = list(starts)
        visited = set()
        while pending:
            node = pending.pop()
            if node in visited:
                continue
            visited.add(node)
            pending.extend(links[node])
        return visited

    forward = closure(edges[begin], edges)
    if end not in forward:
        raise ValueError('NAPI_REGION_END_UNREACHABLE')
    reverse = {key: [] for key in nodes}
    for key, targets in edges.items():
        for target in targets:
            reverse[target].append(key)
    selected = forward & closure([end], reverse)
    # 回到起始写入说明开始边界可重入，不能解释成单次回调后的连续区间。
    if begin in selected:
        raise ValueError('NAPI_REGION_REENTERS_BEGIN')
    cyclic = []
    remaining = set(selected)
    while remaining:
        node = min(remaining)
        component = closure([node], edges) & closure([node], reverse) & selected
        remaining -= component
        if len(component) > 1 or node in edges[node]:
            cyclic.append([list(key) for key in sorted(component)])
    return dict(steps=[nodes[key] for key in sorted(selected)], cyclic_components=cyclic,
                begin=list(begin), end=list(end), scope='NORMAL_PATHS_REACHING_END_ONLY',
                termination_proven=False)


def audit_napi_suffix(events, model, config_hash):
    """重新认证前缀来源，仅输出回调效果与对象实参义务，不改变候选结论。"""
    prefix = audit_bh_prefix(events, model, config_hash)
    report = dict(verdict='Unknown', observations=[], prefix_validation=prefix['model_validation'],
                  continuous_protection_proven=False, object_lifetime_proven=False)
    anchors = [item for item in prefix['observations'] if item['result'] == 'MATCHED_TARGET_BH_PREFIX']
    functions = [item for item in events if item.get('kind') == 'function']
    for anchor in anchors:
        function = next(item for item in functions if item['function_id'] == anchor['function_id'] and item['module_id'] == anchor['module_id'])
        try:
            binding = source_function(function, model['source'])
            use = anchor['use_site']
            begin = (use['block_index'], use['instruction_index'])
            writes = [step for step in sites(function, 'WRITE') if integer_write(function, step) == dict(expression=dict(constant_unsigned='0', width=8), width=8)]
            # 结束写入还须与已认证开始写入匹配同一原始地址；同名字段不足以绑定对象。
            start = next(step for step in sites(function) if (step['block_index'], step['instruction_index']) == tuple(begin))
            writes = [step for step in writes if step.get('object') == start.get('object') and step.get('offset') == start.get('offset') and step.get('object_type') == start.get('object_type') and step.get('bytes') == start.get('bytes')]
            if len(writes) != 1:
                raise ValueError('NAPI_CLEAR_OBJECT_NOT_UNIQUE')
            end = writes[0]
            region = instruction_region(function, tuple(begin), (end['block_index'], end['instruction_index']))
            calls = [step for step in region['steps'] if step['kind'] == 'CALL']
            callees = []
            for call in calls:
                target = call.get('target', {})
                matches = [item for item in functions if item['module_id'] == function['module_id'] and item.get('function') == target.get('name') and target.get('kind') == 'FUNCTION']
                if len(matches) != 1:
                    continue
                callee = matches[0]
                callee_source = source_function(callee, model['source'])
                # 展开一层真实函数体，保留间接调用、实参和释放相关调用，绝不默认其保存 BH。
                effects = sites(callee, 'CALL')
                callees.append(dict(call_site=call, source=callee_source,
                    function_id=callee['function_id'], calls=effects,
                    pointer_reads=sites(callee, 'LOAD'), pointer_writes=sites(callee, 'WRITE'),
                    argument_mapping=call.get('pointer_arguments', []),
                    complete_effect_summary=False, runtime_instance_equal_proven=False))
            report['observations'].append(dict(source=binding, function_id=function['function_id'],
                region=region, call_effect_obligations=calls, direct_callee_obligations=callees, result='BOUNDED_SUFFIX_OBLIGATIONS',
                reason='CALLBACK_EFFECTS_AND_LIFETIME_REQUIRE_REVIEW', verdict='Unknown'))
        except (ValueError, KeyError, TypeError, StopIteration) as error:
            report['observations'].append(dict(result='Unknown', reason=str(error)))
    return report
