"""汇总真实编译调用者及回调可能边，弱符号、局部同名和未解析分派均保留边界。"""
from collections import defaultdict, deque
import json
from pathlib import Path
import re

from percpu.identity import make_id, relative_source
from percpu.replay import digest_file
from percpu.caller_slots import recover_source_slots


def symbol(name, linkage, source, root):
    """局部函数和对象按编译单元隔离，外部符号允许跨单元链接。"""
    scope = relative_source(source, root) if linkage == 'local' else 'external'
    return make_id('FUNCTION', scope, name)


def build_reverse_index(manifest, source_root, targets, target_source, roots=(), depth=16, path_budget=128):
    """为输入单元建立完整边清单；路线例子有预算，类型槽匹配只建立 may 边。"""
    root = str(Path(source_root).resolve())
    target_source = str(Path(target_source).resolve())
    records = [json.loads(line) for line in Path(manifest).read_text().splitlines()]
    execution_path = Path(manifest).parent / 'execution.json'
    execution = json.loads(execution_path.read_text())
    if '--callers-only' not in execution.get('scanner_options', []):
        raise ValueError('caller execution mode missing')
    facts = []
    gaps = []
    modules = {}
    for record in records:
        if record.get('execution_id') != execution.get('execution_id'):
            raise ValueError('caller execution identity mismatch')
        if record.get('compile_returncode') != 0 or record.get('scan_returncode') != 0:
            gaps.append(dict(reason='CALLER_INPUT_FAILED', source=record['source']))
            continue
        if digest_file(record['ir']) != record['ir_sha256'] or digest_file(record['index']) != record['index_sha256']:
            raise ValueError('caller index input changed')
        source = str(Path(record['source']).resolve())
        if record.get('source_sha256') != digest_file(source) or not record.get('source_unchanged'):
            raise ValueError('caller index source changed')
        modules[record['ir_sha256']] = {name: record.get(name) for name in ('source', 'source_sha256', 'ir', 'ir_sha256', 'index', 'index_sha256')}
        rows = [json.loads(line) for line in Path(record['index']).read_text().splitlines()]
        if not any(row['kind'] == 'caller_index_model' for row in rows):
            raise ValueError('full scanner output is not a lightweight caller index')
        facts.extend(dict(row, tu=source, ir_sha256=record['ir_sha256']) for row in rows)
    functions = {}
    definitions = defaultdict(list)
    bodies = {}
    for fact in facts:
        if fact['kind'] != 'caller_function':
            continue
        identity = symbol(fact['function'], fact['function_linkage'], fact['tu'], root)
        node = make_id('CALLER_BODY', identity, fact['ir_sha256'])
        item = dict(fact, node_id=node, function_id=identity)
        functions[node] = item
        definitions[identity].append(node)
        bodies[fact['ir_sha256'], fact['function']] = node
    recovered_slots = recover_source_slots(facts, functions, bodies)
    gaps.extend(fact for fact in facts if fact['kind'] == 'caller_gap')

    def resolve(name, linkage, fact):
        """已选单元内唯一强定义覆盖弱定义，歧义不任意选一条。"""
        identity = symbol(name, linkage, fact['tu'], root)
        candidates = definitions[identity]
        strong = [node for node in candidates if not functions[node]['weak']]
        options = strong or candidates
        if len(options) == 1:
            return options[0]
        return None

    def object_key(name, linkage, source):
        """对象只用于关联初始化器，类型相等不表示动态对象相等。"""
        return (relative_source(source, root) if linkage == 'local' else 'external', name)

    def pointer_object(pointer, fact):
        """仅识别索引明确给出的全局根，形参和 SSA 根保持未知。"""
        base = pointer.get('base', {})
        if base.get('value_kind') != 'GLOBAL':
            return None
        return object_key(base['symbol'], base['linkage'], fact['tu'])

    edges = {}
    references = []
    slots = []
    pointer_links = defaultdict(set)
    for fact in facts:
        if fact['kind'] == 'caller_callback_slot':
            target = resolve(fact['target'], fact['target_linkage'], fact)
            slots.append(dict(fact, target_node=target,
                              object=object_key(fact['global'], fact['global_linkage'], fact['tu'])))
        elif fact['kind'] == 'caller_global_pointer':
            key = object_key(fact['global'], fact['global_linkage'], fact['tu'])
            pointer_links[key].add(object_key(fact['target_global'], fact['target_global_linkage'], fact['tu']))

    def add_edge(parent, target, kind, fact, **details):
        """每条边保存原始站点和成立条件，不把 may 回调变成已证明调用。"""
        if parent is None or target is None:
            return
        value = dict(caller=parent, callee=target, kind=kind, source=fact['tu'],
                     ir_sha256=fact['ir_sha256'], block_index=fact.get('block_index'),
                     instruction_index=fact.get('instruction_index'), debug_locations=fact.get('debug_locations', []), **details)
        identifier = make_id('REVERSE_CALL_EDGE', value)
        edges[identifier] = dict(value, edge_id=identifier)

    indirect = []
    registrations = []
    parameter_slots = defaultdict(list)
    transfers = defaultdict(set)
    for fact in facts:
        if fact['kind'] == 'caller_pointer_store' and fact.get('slot_type'):
            if fact.get('source_slot_type'):
                transfers[fact['slot_type'], fact['slot_offset']].add((fact['source_slot_type'], fact['source_slot_offset']))
            destination = fact['stored_to']['base']
            for value in fact.get('stored_value_alternatives', [fact.get('stored_value', {})]):
                if value.get('value_kind') == 'ARGUMENT':
                    parameter_slots[bodies[fact['ir_sha256'], fact['function']], value['argument_index']].append(
                        (destination.get('argument_index') if destination.get('value_kind') == 'ARGUMENT' else None, fact['slot_type'], fact['slot_offset']))
    for _ in range(8):
        changed = False
        for fact in facts:
            if fact['kind'] != 'caller_call' or fact['call_kind'] != 'DIRECT':
                continue
            callee = resolve(fact['callee'], fact['callee_linkage'], fact)
            parent = bodies.get((fact['ir_sha256'], fact['function']))
            arguments = {item['index']: item for item in fact['pointer_arguments']}
            for index, argument in arguments.items():
                base = argument['base']
                if base.get('value_kind') != 'ARGUMENT':
                    continue
                for destination, type, offset in list(parameter_slots[callee, index]):
                    actual = arguments.get(destination, {}).get('base', {})
                    item = (actual.get('argument_index') if actual.get('value_kind') == 'ARGUMENT' else None, type, offset)
                    key = parent, base['argument_index']
                    if item not in parameter_slots[key]:
                        parameter_slots[key].append(item)
                        changed = True
        if not changed:
            break
    if changed:
        gaps.append(dict(reason='CALLER_PARAMETER_SLOT_FIXED_POINT_BUDGET'))
    for fact in facts:
        parent = bodies.get((fact['ir_sha256'], fact.get('function')))
        if fact['kind'] == 'caller_callback_store':
            target = resolve(fact['target'], fact['target_linkage'], fact)
            slots.append(dict(fact, target_node=target, object=pointer_object(fact['stored_to'], fact),
                              byte_offset=fact['stored_to']['byte_offset'], constant=False))
        elif fact['kind'] == 'caller_pointer_store':
            for alternative in fact.get('stored_value_alternatives', []):
                if alternative.get('function_target'):
                    slots.append(dict(fact, target_node=resolve(alternative['function_target'], alternative['function_target_linkage'], fact),
                                      object=pointer_object(fact['stored_to'], fact), byte_offset=fact['stored_to']['byte_offset'], constant=False))
                if alternative.get('reason') == 'CALLER_VALUE_BUDGET':
                    gaps.append(dict(reason='CALLER_VALUE_BUDGET', source=fact['tu'], function=fact['function']))
        if fact['kind'] == 'caller_function_operand':
            references.append(dict(fact, target_node=resolve(fact['target'], fact['target_linkage'], fact)))
        if fact['kind'] != 'caller_call':
            continue
        if fact['call_kind'] == 'DIRECT':
            target = resolve(fact['callee'], fact['callee_linkage'], fact)
            add_edge(parent, target, 'DIRECT_IR', fact,
                     link_resolution='STRONG_OVERRIDES_WEAK' if fact.get('callee_weak') and target and not functions[target]['weak'] else 'UNIQUE_VISIBLE_DEFINITION')
        elif fact['call_kind'] == 'INDIRECT':
            indirect.append(fact)
        for argument in fact.get('pointer_arguments', []):
            if argument.get('function_target'):
                target = resolve(argument['function_target'], argument['function_target_linkage'], fact)
                callee = resolve(fact['callee'], fact['callee_linkage'], fact) if fact.get('callee') else None
                for destination, type, offset in parameter_slots[callee, argument['index']]:
                    actual = next((item for item in fact['pointer_arguments'] if item['index'] == destination), {})
                    slots.append(dict(fact, target_node=target, object=pointer_object(actual, fact),
                                      byte_offset=offset, slot_type=type, slot_offset=offset, constant=False,
                                      registration_api=fact.get('callee')))
                registrations.append(dict(caller=parent, api=fact.get('callee'), argument_index=argument['index'],
                    target_node=target, source=fact['tu'], scope='FUNCTION_ARGUMENT_REQUIRES_DISPATCH_OR_STORE_BINDING'))
                for invocation in facts:
                    alternatives = invocation.get('called_value_alternatives', [invocation.get('called_value', {})])
                    parameter_called = any(value.get('value_kind') == 'ARGUMENT' and value.get('argument_index') == argument['index'] for value in alternatives)
                    if invocation['kind'] == 'caller_call' and invocation['call_kind'] == 'INDIRECT' and bodies.get((invocation['ir_sha256'], invocation['function'])) == callee and parameter_called:
                        add_edge(callee, target, 'MAY_CALLBACK_PARAMETER', invocation,
                                 required=['MATCHING_PARAMETER_BINDING_FROM_CALLER'], argument_binding_caller=parent)

    slots_by_type = defaultdict(list)
    slots_by_address = defaultdict(list)
    slots_by_object = defaultdict(list)
    for slot in slots:
        slots_by_type[slot.get('slot_type'), slot.get('slot_offset')].append(slot)
        slots_by_address[slot['object'], slot['byte_offset']].append(slot)
        slots_by_object[slot['object']].append(slot)
    for fact in indirect:
        parent = bodies.get((fact['ir_sha256'], fact['function']))
        object = pointer_object(fact.get('loaded_from', {}), fact)
        candidates = slots_by_address[object, fact.get('loaded_from', {}).get('byte_offset')] if object is not None else []
        if fact.get('slot_type'):
            pending_types = [(fact['slot_type'], fact.get('slot_offset'))]
            seen_types = set()
            while pending_types and len(seen_types) < 32:
                key = pending_types.pop()
                if key not in seen_types:
                    seen_types.add(key)
                    candidates = candidates + slots_by_type[key]
                    pending_types.extend(sorted(transfers[key] - seen_types))
            if pending_types:
                gaps.append(dict(reason='CALLER_SLOT_TRANSFER_BUDGET', source=fact['tu'], function=fact['function']))
        for slot in candidates:
            exact = object is not None and slot['object'] == object and slot['byte_offset'] == fact.get('loaded_from', {}).get('byte_offset')
            typed = bool(fact.get('slot_type')) and (slot.get('slot_type'), slot.get('slot_offset')) in seen_types
            if exact or typed:
                add_edge(parent, slot['target_node'], 'CONSTANT_GLOBAL_CALLBACK' if exact and slot['constant'] else 'MAY_CALLBACK_SLOT', fact,
                         binding='SAME_GLOBAL_SLOT' if exact else 'TYPE_AND_OFFSET_ONLY',
                         descriptor_source=slot['tu'], descriptor_global=slot.get('global'),
                         required=[] if exact and slot['constant'] else ['MATCHING_DYNAMIC_OBJECT_AND_SLOT_VALUE_REACHES_CALL'])

    for fact in facts:
        if fact['kind'] != 'caller_call' or fact['call_kind'] != 'DIRECT':
            continue
        for argument in fact.get('pointer_arguments', []):
            object = pointer_object(argument, fact)
            if object is None:
                continue
            pending = [object]
            reached = set()
            while pending:
                current = pending.pop()
                if current not in reached:
                    reached.add(current)
                    pending.extend(sorted(pointer_links[current] - reached))
            for current in sorted(reached):
                for slot in slots_by_object[current]:
                    registrations.append(dict(caller=bodies.get((fact['ir_sha256'], fact['function'])),
                        api=fact['callee'], argument_index=argument['index'], object=object,
                        descriptor_global=slot.get('global'), target_node=slot['target_node'], source=fact['tu'],
                        block_index=fact['block_index'], instruction_index=fact['instruction_index'],
                        scope='OBJECT_ARGUMENT_CONTAINS_CALLBACK_NOT_AUTOMATIC_DISPATCH_PROOF'))

    assembly = []
    for fact in facts:
        if fact['kind'] != 'caller_module_assembly':
            continue
        text = fact['assembly']
        for node, function in functions.items():
            if function['tu'] != fact['tu']:
                continue
            if re.search(r'(?<![\w.$])' + re.escape(function['function']) + r'(?![\w.$])', text):
                assembly.append(dict(target_node=node, function=function['function'], source=fact['tu'],
                    kind='INITCALL_ASSEMBLY_REFERENCE' if '.initcall' in text else 'EXPORT_OR_OTHER_ASSEMBLY_REFERENCE',
                    assembly_sha256=make_id('CALLER_ASSEMBLY', text), assembly=text))
    incoming = defaultdict(list)
    for edge in edges.values():
        incoming[edge['callee']].append(edge)
    root_names = set(roots)
    reports = []
    for name in targets:
        target_nodes = [node for node, function in functions.items() if function['function'] == name and function['tu'] == target_source]
        if len(target_nodes) != 1:
            reports.append(dict(function=name, status='TARGET_DEFINITION_NOT_UNIQUE', paths=[], pending=[]))
            continue
        start = target_nodes[0]
        queue = deque([(start, [], {start})])
        paths = []
        expanded = 0
        overflow = False
        while queue and len(paths) < path_budget and expanded < 4096:
            expanded += 1
            current, route, active = queue.popleft()
            edges_here = incoming[current]
            reason = 'REVIEWED_ROOT_NAME_REQUIRES_SOURCE_CONTRACT' if functions[current]['function'] in root_names else (
                'CALLER_DEPTH_BOUND' if len(route) >= depth else 'NO_MORE_CALLERS_IN_SELECTED_IR' if not edges_here else None)
            if reason:
                paths.append(dict(root_node=current, reason=reason, edge_ids=[edge['edge_id'] for edge in reversed(route)],
                                  contains_may_callback=any(edge['kind'].startswith('MAY') for edge in route)))
                continue
            for edge in edges_here:
                if edge['caller'] in active:
                    paths.append(dict(root_node=edge['caller'], reason='RECURSIVE_CALLER_COMPONENT',
                                      edge_ids=[step['edge_id'] for step in reversed(route + [edge])], contains_may_callback=True))
                else:
                    if len(queue) < 4096:
                        queue.append((edge['caller'], route + [edge], active | {edge['caller']}))
                    else:
                        overflow = True
        reports.append(dict(function=name, target_node=start, status='BOUNDED_CALLER_INVENTORY',
            direct_callers=[edge for edge in incoming[start] if edge['kind'] == 'DIRECT_IR'],
            callback_callers=[edge for edge in incoming[start] if edge['kind'] != 'DIRECT_IR'],
            address_references=[fact for fact in references if fact['target_node'] == start],
            initializer_slots=[slot for slot in slots if slot['target_node'] == start],
            assembly_references=[fact for fact in assembly if fact['target_node'] == start],
            paths=paths[:path_budget], pending=[dict(node=node, depth=len(route)) for node, route, _ in list(queue)[:128]],
            pending_count=len(queue), expanded_routes=expanded,
            truncated=bool(queue) or len(paths) > path_budget or overflow))
    return dict(schema_version=1, model='REVERSE_CALLER_INDEX_V1', source_root=root,
        manifest_sha256=digest_file(manifest), modules=list(modules.values()), functions=list(functions.values()),
        execution_path=str(execution_path.resolve()), execution_sha256=digest_file(execution_path),
        config_sha256=execution.get('config_sha256'),
        edges=list(edges.values()), registrations=sorted(registrations, key=lambda item: json.dumps(item, sort_keys=True)), targets=reports,
        gaps=gaps, indirect_calls=indirect,
        unresolved_indirect_calls=[fact for fact in indirect if not any(edge['ir_sha256'] == fact['ir_sha256'] and edge['caller'] == bodies.get((fact['ir_sha256'], fact['function'])) and edge['block_index'] == fact['block_index'] and edge['instruction_index'] == fact['instruction_index'] for edge in edges.values())],
        recovered_source_slots=recovered_slots,
        slot_transfers=[dict(destination_type=key[0], destination_offset=key[1], source_type=value[0], source_offset=value[1])
                        for key, values in transfers.items() for value in sorted(values)],
        boundaries=['SOURCE_PREFILTER_IS_NOT_FULL_CONFIGURED_TU_COVERAGE', 'TYPE_SLOT_EDGES_ARE_MAY_ONLY',
                    'NO_VISIBLE_CALLER_IS_NOT_AUTOMATIC_ENTRY', 'EXPORTED_SYMBOLS_ALLOW_EXTERNAL_CALLERS',
                    'ROUTE_EXAMPLES_HAVE_DEPTH_AND_COUNT_BUDGETS'], global_safety_proven=False)
