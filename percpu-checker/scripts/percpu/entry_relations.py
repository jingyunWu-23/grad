"""恢复跨入口的符号对象链和局部 IRQ 保持证据，不把对象类型或形参编号当作实例身份。"""
from collections import defaultdict
import json
from pathlib import Path

from percpu.aperfmperf_static import reviewed_writer_prefix
from percpu.identity import make_id
from percpu.replay import digest_file
from percpu.caller_slots import recover_source_slots


def value_key(value, fact):
    """SSA 与形参身份始终包含编译体和函数，不跨入口直接合并相同编号。"""
    kind = value.get('value_kind')
    frame = (fact['ir_sha256'], fact.get('function'))
    if kind == 'ARGUMENT':
        return kind, frame, value['argument_index']
    if kind == 'INSTRUCTION':
        return kind, frame, value['block_index'], value['instruction_index']
    if kind == 'GLOBAL':
        return kind, fact['tu'] if value['linkage'] == 'local' else 'external', value['symbol']
    return None


class PointerRelations:
    """只沿原始 pointer load 的真实 SSA 依赖恢复字段路径，未知计算和预算均显式停止。"""

    def __init__(self, facts):
        """保留重复定义歧义，不用字典覆盖成唯一关系。"""
        self.loads = defaultdict(list)
        for fact in facts:
            if fact['kind'] == 'caller_pointer_load':
                self.loads[value_key(fact['value'], fact)].append(fact)

    def expression(self, pointer, fact, budget=12):
        """返回带帧身份的根及逐次内存解引用偏移；这不认证另一个入口提供同一根。"""
        current = pointer
        seen = set()
        steps = []
        while len(steps) <= budget:
            key = value_key(current.get('base', {}), fact)
            offset = current.get('byte_offset')
            if type(offset) is not int or key is None:
                return dict(status='UNKNOWN', reason='UNRESOLVED_POINTER_ROOT', steps=list(reversed(steps)))
            if key[0] in ('ARGUMENT', 'GLOBAL'):
                return dict(status='SYMBOLIC_POINTER_PATH', root=key, byte_offset=offset, steps=list(reversed(steps)),
                            cross_entry_root_equality_proven=False)
            if key in seen:
                return dict(status='UNKNOWN', reason='POINTER_LOAD_CYCLE', steps=list(reversed(steps)))
            seen.add(key)
            choices = self.loads[key]
            if len(choices) != 1:
                return dict(status='UNKNOWN', reason='POINTER_LOAD_MISSING_OR_AMBIGUOUS', steps=list(reversed(steps)))
            load = choices[0]
            steps.append(dict(byte_offset=offset, loaded_pointer_site=dict(block_index=load['block_index'], instruction_index=load['instruction_index']),
                              slot_type=load.get('slot_type'), slot_offset=load.get('slot_offset')))
            current = load['loaded_from']
        return dict(status='UNKNOWN', reason='POINTER_PATH_BUDGET', steps=list(reversed(steps)))


def object_transport(facts):
    """连接发布指针与同一 SSA 对象的后续字段赋值；成功返回及后续无覆盖仍需单列。"""
    stores = defaultdict(list)
    for fact in facts:
        if fact['kind'] == 'caller_pointer_store':
            stores[fact['ir_sha256'], fact['function']].append(fact)
    result = []
    for frame, rows in stores.items():
        for publication in rows:
            pointer = value_key(publication['stored_value'], publication)
            if pointer is None:
                continue
            destination = publication['stored_to']['base']
            if destination.get('value_kind') != 'ARGUMENT':
                continue
            for field in rows:
                if field is publication or value_key(field['stored_to']['base'], field) != pointer or field['stored_value'].get('value_kind') != 'ARGUMENT':
                    continue
                if publication['block_index'] != field['block_index'] or publication['instruction_index'] >= field['instruction_index']:
                    continue
                result.append(dict(function=frame[1], ir_sha256=frame[0],
                    published_into_argument=destination['argument_index'], publication_offset=publication['stored_to']['byte_offset'],
                    shared_pointer_value=pointer, field_value_argument=field['stored_value']['argument_index'],
                    field_offset=field['stored_to']['byte_offset'], slot_type=field.get('slot_type'),
                    publication_site=[publication['block_index'], publication['instruction_index']],
                    descriptor_store_site=[field['block_index'], field['instruction_index']],
                    result='SAME_SSA_PUBLISHED_OBJECT_AND_FIELD_STORE',
                    conditions=['both observed stores executed; caller uses object only after successful constructor return',
                                'same receiver object in later entry; no intervening overwrite or release'],
                    global_instance_relation_proven=False))
    return result


def registration_bindings(facts):
    """沿明确的全局初始化器链接关联注册参数与回调描述表，保留链上字段的可变性。"""
    links = defaultdict(list)
    slots = defaultdict(list)
    for fact in facts:
        if fact['kind'] in ('caller_global_pointer', 'caller_callback_slot'):
            key = value_key(dict(value_kind='GLOBAL', symbol=fact['global'], linkage=fact['global_linkage']), fact)
            (links if fact['kind'] == 'caller_global_pointer' else slots)[key].append(fact)
    parameters = {'register_syscore': 0, 'seq_open': 1, 'queue_work_on': 2, 'proc_create': 3, 'subsys_interface_register': 0}
    result = []
    for fact in facts:
        if fact['kind'] != 'caller_call' or fact.get('call_kind') != 'DIRECT' or fact['callee'] not in parameters:
            continue
        argument = next((item for item in fact['pointer_arguments'] if item['index'] == parameters[fact['callee']]), {})
        key = value_key(argument.get('base', {}), fact)
        if key is None or key[0] != 'GLOBAL' or argument.get('byte_offset') != 0:
            continue
        pending = [(key, [])]
        seen = set()
        while pending and len(seen) < 32:
            current, chain = pending.pop()
            if current in seen:
                continue
            seen.add(current)
            for slot in slots[current]:
                result.append(dict(api=fact['callee'], function=fact['function'], source=fact['tu'], ir_sha256=fact['ir_sha256'],
                    registration_site=[fact['block_index'], fact['instruction_index']], root_global=key,
                    pointer_arguments=fact['pointer_arguments'],
                    descriptor_chain=chain, descriptor_global=current, callback=slot['target'],
                    callback_linkage=slot['target_linkage'], callback_offset=slot['byte_offset'], descriptor_constant=slot['constant'],
                    result='GLOBAL_REGISTRATION_ARGUMENT_AND_INITIALIZER_CALLBACK_BOUND',
                    scope='REGISTRATION_ARGUMENT_AND_INITIALIZER_IDENTITY_NOT_DYNAMIC_DISPATCH',
                    remaining_unknowns=['registration success/lifetime and list membership', 'no overwrite of mutable root or descriptor fields',
                                        'same dynamic receiver reaches dispatcher']))
            for link in links[current]:
                target = value_key(dict(value_kind='GLOBAL', symbol=link['target_global'], linkage=link['target_global_linkage']), link)
                if link.get('target_offset') == 0:
                    pending.append((target, chain + [dict(owner=current, field_offset=link['byte_offset'], target=target, owner_constant=link['constant'])]))
    return result


def instantiate_dispatch_paths(facts, graph, relations, dispatches, depth=2):
    """仅按真实直接边代入形参路径；根帧随实际实参变化，循环和超深路径不展开。"""
    functions = {body['node_id']: body for body in graph['functions']}
    sites = {(fact['ir_sha256'], fact.get('function'), fact.get('block_index'), fact.get('instruction_index')): fact
             for fact in facts if fact['kind'] == 'caller_call' and fact.get('call_kind') == 'DIRECT'}
    generated = []
    pending = dispatches
    for _ in range(depth):
        following = []
        for edge in graph['edges']:
            if edge['kind'] != 'DIRECT_IR':
                continue
            caller = functions[edge['caller']]
            callee = functions[edge['callee']]
            call = sites.get((edge['ir_sha256'], caller['function'], edge['block_index'], edge['instruction_index']))
            if call is None:
                continue
            for dispatch in pending:
                path = dispatch['pointer_path']
                root = path.get('root', [])
                chain = dispatch.get('argument_bindings', [])
                if path.get('status') != 'SYMBOLIC_POINTER_PATH' or not root or root[0] != 'ARGUMENT' or dispatch.get('caller_function', dispatch['function']) != callee['function'] or dispatch.get('caller_ir_sha256', dispatch['ir_sha256']) != callee['ir_sha256'] or any(item['edge_id'] == edge['edge_id'] for item in chain):
                    continue
                argument = next((item for item in call['pointer_arguments'] if item['index'] == root[2]), None)
                actual = relations.expression(argument, call) if argument else {}
                if actual.get('status') != 'SYMBOLIC_POINTER_PATH':
                    continue
                steps = [dict(item) for item in actual['steps']]
                offset = actual['byte_offset']
                if steps:
                    steps[-1]['byte_offset'] += path['byte_offset']
                else:
                    offset += path['byte_offset']
                steps.extend(path['steps'])
                following.append(dict(dispatch, caller_function=caller['function'], caller_ir_sha256=caller['ir_sha256'],
                    pointer_path=dict(status='SYMBOLIC_POINTER_PATH', root=actual['root'], byte_offset=offset, steps=steps,
                                      cross_entry_root_equality_proven=False),
                    argument_bindings=chain + [dict(edge_id=edge['edge_id'], argument_index=root[2])]))
        generated.extend(following)
        pending = following
        if not pending:
            break
    return generated


def constructor_dispatch_bridges(registrations, transports, dispatches):
    """精确连接已观察的 seq_open 发布字段和描述表字段；跨入口 receiver 相等保留为条件。"""
    result = []
    for registration in registrations:
        if registration['api'] != 'seq_open':
            continue
        receiver = next((argument for argument in registration['pointer_arguments'] if argument['index'] == 0), None)
        if receiver is None:
            continue
        for transport in transports:
            if transport['function'] != 'seq_open' or transport['field_value_argument'] != 1 or transport['published_into_argument'] != 0 or transport['slot_type'] != 'struct.seq_file':
                continue
            for dispatch in dispatches:
                path = dispatch['pointer_path']
                steps = path.get('steps', [])
                if dispatch['slot_type'] != 'struct.seq_operations' or path.get('status') != 'SYMBOLIC_POINTER_PATH' or len(steps) < 2:
                    continue
                suffix = ([path['byte_offset']] + [step['byte_offset'] for step in steps])[-3:]
                expected = [transport['publication_offset'], transport['field_offset'], registration['callback_offset']]
                if suffix != expected or steps[-1].get('slot_type') != transport['slot_type'] or steps[-1].get('slot_offset') != transport['field_offset']:
                    continue
                result.append(dict(registration_function=registration['function'], constructor='seq_open',
                    descriptor=registration['descriptor_global'], callback=registration['callback'],
                    receiver_at_registration=receiver, dispatch_function=dispatch['function'], dispatch_site=dispatch['site'],
                    argument_bindings=dispatch.get('argument_bindings', []), calling_function=dispatch.get('caller_function'),
                    receiver_at_dispatch=path['root'], constructor_store_sites=[transport['publication_site'], transport['descriptor_store_site']],
                    matching_field_offsets=expected, result='CONDITIONAL_CONSTRUCTOR_DISPATCH_FIELD_CHAIN',
                    conditions=['the dispatcher receives the same file produced by the successful open',
                                'no overwrite of file.private_data or seq_file.op; object not released'],
                    cross_entry_receiver_equality_proven=False))
    return result


def writer_serialization(facts, graph, protocol):
    """只验证真实事务本体保持 IRQ 屏蔽；获取指针之前/之后的未知前缀不得被略过。"""
    regions = protocol.get('ir_regions', {})
    if regions.get('status') != 'BOUND_ACTUAL_IR_REGIONS':
        return dict(result='Unknown', reason='BOUND_PROTOCOL_REQUIRED')
    writers = [record for record in regions['records'] if record['region']['kind'] == 'WRITER']
    if len(writers) != 1:
        return dict(result='Unknown', reason='WRITER_REGION_NOT_UNIQUE')
    writer = writers[0]
    bodies = [body for body in graph['functions'] if body['function_id'] == writer['function_id']]
    if len(bodies) != 1:
        return dict(result='Unknown', reason='CALLER_BODY_NOT_UNIQUE')
    body = bodies[0]
    if make_id('MODULE', body['ir_sha256']) != writer['module_id']:
        return dict(result='Unknown', reason='WRITER_IR_BINDING_MISMATCH')
    rows = [fact for fact in facts if fact.get('function') == writer['function'] and fact['ir_sha256'] == body['ir_sha256'] and fact['kind'] == 'caller_call']
    steps = writer['region']['steps']
    begin = next(step['site'] for step in steps if step['role'] == 'BEGIN_READ')
    end = next(step['site'] for step in steps if step['role'] == 'END_WRITE')
    if begin['block_index'] != end['block_index']:
        return dict(result='Unknown', reason='WRITER_MULTI_BLOCK_REGION_UNSUPPORTED')
    inside = [row for row in rows if row['block_index'] == begin['block_index'] and begin['instruction_index'] <= row['instruction_index'] <= end['instruction_index']]
    barriers = {(step['site']['block_index'], step['site']['instruction_index']) for step in steps if step['role'] == 'BARRIER'}
    proven = len(barriers) >= 2 and {(row['block_index'], row['instruction_index']) for row in inside} == barriers and all(row.get('call_kind') == 'INLINE_ASM' and row.get('sync_effect') == 'PRESERVE' for row in inside)
    successors = {block['index']: set(block['successors']) for block in body['blocks']}
    reverse = defaultdict(set)
    for parent, children in successors.items():
        for child in children:
            reverse[child].add(parent)

    def closure(start, edges):
        """只取可达块集合；不把这个集合当作经过语义约束验证的完整执行路线。"""
        seen = set()
        pending = [start]
        while pending:
            block = pending.pop()
            if block not in seen:
                seen.add(block)
                pending.extend(edges.get(block, set()) - seen)
        return seen

    acquire = writer['region']['sequence_base']
    relevant = closure(acquire['block_index'], successors) & closure(begin['block_index'], reverse)
    prefix = [row for row in rows if row['block_index'] in relevant and
              (row['block_index'] != acquire['block_index'] or row['instruction_index'] >= acquire['instruction_index']) and
              (row['block_index'] != begin['block_index'] or row['instruction_index'] < begin['instruction_index'])]
    gaps = [row for row in prefix if row.get('call_kind') != 'INLINE_ASM' or row.get('sync_effect') not in ('PRESERVE', 'IRQ_DISABLE')]
    prefix_review = reviewed_writer_prefix(gaps, graph.get('source_root'), graph.get('config_sha256'), body['ir_sha256'])
    listed_tick_edges = sorted((dict(caller=row['function'], callee=row['callee'],
                                     site=[row['block_index'], row['instruction_index']], ir_sha256=row['ir_sha256'])
                                for row in facts if row['kind'] == 'caller_call' and row.get('call_kind') == 'DIRECT'
                                and (row['function'], row.get('callee')) in
                                {('update_process_times', 'sched_tick'), ('sched_tick', writer['function'])}),
                               key=lambda row: (row['caller'], row['ir_sha256'], row['site']))
    return dict(result='CONDITIONAL_LOCAL_WRITER_SERIALIZATION' if proven else 'Unknown',
        transaction_irq_mask_preservation='PROVEN_FOR_BOUND_REGION' if proven else 'UNKNOWN',
        function=writer['function'], ir_sha256=body['ir_sha256'], resource_id=regions['resource_id'],
        function_id=writer['function_id'], module_id=writer['module_id'],
        begin_site=begin['access_site_id'], end_site=end['access_site_id'],
        checked_call_sites=[[row['block_index'], row['instruction_index']] for row in inside],
        prefix_review=prefix_review, observed_tick_edges=listed_tick_edges,
        prefix_unresolved_calls=[{key: row.get(key) for key in ('block_index', 'instruction_index', 'callee', 'call_kind', 'sync_effect', 'debug_locations')} for row in gaps],
        conditions=['all considered writers are maskable local IRQ invocations',
                    'IRQ disabled and current CPU stable from per-CPU capture through transaction entry',
                    'each writer targets its current CPU copy; different CPUs have disjoint copies'],
        scope='BOUND_TRANSACTION_AND_DECLARED_LOCAL_IRQ_WRITERS_ONLY',
        remaining_unknowns=['acquire-to-transaction prefix including tracing callbacks', 'all caller coverage, NMI and opaque aliases',
                            'initialization/CPUHP phase relations outside payload transaction'],
        global_writer_serialization_proven=False, verdict='Unknown')


def analyze_entry_relations(manifest_path, graph_path, protocol_path):
    """绑定真实模块、配置及资源协议输入；全部关系作为独立局部义务保存。"""
    graph = json.loads(Path(graph_path).read_text())
    protocol = json.loads(Path(protocol_path).read_text())
    if graph.get('model') != 'REVERSE_CALLER_INDEX_V1' or graph['manifest_sha256'] != digest_file(manifest_path) or digest_file(graph['execution_path']) != graph['execution_sha256']:
        raise ValueError('ENTRY_RELATION_INPUT_MISMATCH')
    if protocol.get('ir_regions', {}).get('status') != 'BOUND_ACTUAL_IR_REGIONS':
        raise ValueError('ENTRY_RELATION_BOUND_PROTOCOL_REQUIRED')
    facts = []
    for module in graph['modules']:
        for name in ('source', 'ir', 'index'):
            if digest_file(module[name]) != module[name + '_sha256']:
                raise ValueError('ENTRY_RELATION_MODULE_CHANGED')
        facts.extend(dict(row, ir_sha256=module['ir_sha256'], tu=module['source']) for row in map(json.loads, Path(module['index']).read_text().splitlines()))
    functions = {body['node_id']: body for body in graph['functions']}
    bodies = {(body['ir_sha256'], body['function']): body['node_id'] for body in graph['functions']}
    for record in protocol['ir_regions']['records']:
        matches = [body for body in graph['functions'] if body['function_id'] == record['function_id'] and make_id('MODULE', body['ir_sha256']) == record['module_id']]
        if len(matches) != 1:
            raise ValueError('ENTRY_RELATION_PROTOCOL_IR_MISMATCH')
    for relative, expected in protocol.get('source_hashes', {}).items():
        if digest_file(Path(graph['source_root']) / relative) != expected:
            raise ValueError('ENTRY_RELATION_PROTOCOL_SOURCE_CHANGED')
    if not any(fact['kind'] == 'caller_pointer_load' for fact in facts):
        raise ValueError('ENTRY_RELATION_POINTER_LOAD_EXPORT_REQUIRED')
    recover_source_slots(facts, functions, bodies)
    relations = PointerRelations(facts)
    slots = {'struct.seq_operations', 'struct.syscore_ops', 'struct.worker', 'struct.hrtimer', 'struct.clock_event_device', 'struct.freq_attr', 'struct.sysfs_ops', 'struct.tracepoint_func'}
    dispatches = [dict(function=fact['function'], ir_sha256=fact['ir_sha256'], slot_type=fact['slot_type'], slot_offset=fact.get('slot_offset'),
                      site=[fact['block_index'], fact['instruction_index']], pointer_path=relations.expression(fact.get('loaded_from', {}), fact))
                  for fact in facts if fact['kind'] == 'caller_call' and fact.get('call_kind') == 'INDIRECT' and fact.get('slot_type') in slots]
    registrations = registration_bindings(facts)
    transports = object_transport(facts)
    instantiated = instantiate_dispatch_paths(facts, graph, relations, dispatches)
    result = dict(model='STATIC_ENTRY_RELATIONS_V1', graph_sha256=digest_file(graph_path), protocol_sha256=digest_file(protocol_path),
        config_sha256=graph['config_sha256'], registrations=registrations, object_transport=transports,
        constructor_dispatch_bridges=constructor_dispatch_bridges(registrations, transports, dispatches + instantiated),
        instantiated_dispatch_pointer_paths=instantiated, pointer_instantiation_depth=2,
        dispatch_pointer_paths=dispatches, writer_serialization=writer_serialization(facts, graph, protocol),
        global_safety_proven=False, verdict='Unknown')
    result['evidence_id'] = make_id('ENTRY_RELATIONS', result)
    return result


def attach_candidate_relations(evidence, report_path):
    """逐候选关联局部关系，不覆盖旧验证或把接收对象相等从条件改为事实。"""
    report = json.loads(Path(report_path).read_text())
    if report['target_config_sha256'] != evidence['config_sha256']:
        raise ValueError('ENTRY_RELATION_REPORT_CONFIG_MISMATCH')
    writer = evidence['writer_serialization']
    matched = []
    for rule, rows in report['results'].items():
        for row in rows:
            candidate = row['static']
            relevant = bool(writer.get('function_id')) and candidate.get('function_id') == writer['function_id'] and candidate.get('module_id') == writer.get('module_id') if rule == 'RQ1' else bool(writer.get('resource_id')) and candidate.get('resource_id') == writer['resource_id'] if rule == 'RQ3' else False
            if not relevant:
                continue
            resolutions = []
            if writer.get('transaction_irq_mask_preservation') == 'PROVEN_FOR_BOUND_REGION':
                resolutions.append(dict(question='WRITER_TRANSACTION_IRQ_MASK_PRESERVATION', result='PROVEN_FOR_BOUND_REGION',
                                        conditions=writer['conditions'], scope=writer['scope'], global_safety_proven=False))
            prefix = writer.get('prefix_review', {})
            if prefix.get('status') == 'CONDITIONAL_PREFIX_IRQ_PRESERVATION':
                resolutions.append(dict(question='WRITER_ACQUIRE_TO_TRANSACTION_PREFIX',
                    result=prefix['status'], conditions=prefix['conditions'],
                    irq_preserving_normal_path_sites=prefix['irq_preserving_normal_path_sites'],
                    conditional_trace_sites=prefix['conditional_trace_sites'], global_safety_proven=False))
            if rule == 'RQ3':
                bridges = [bridge for bridge in evidence['constructor_dispatch_bridges'] if bridge['callback'] == 'show_cpuinfo']
                if bridges:
                    resolutions.append(dict(question='PROC_SEQFILE_CONSTRUCTOR_TO_DISPATCH', result='CONDITIONAL_SYMBOLIC_FIELD_CHAIN',
                        matching_field_offsets=bridges[0]['matching_field_offsets'],
                        conditions=bridges[0]['conditions'], cross_entry_receiver_equality_proven=False, global_safety_proven=False))
            matched.append(dict(candidate_id=row['candidate_id'], rule=rule, verdict='Unknown', retain_candidate=True,
                prior_resolved_subobligations=row.get('resolved_subobligations', []), resolved_subobligations=resolutions,
                remaining_unknowns=writer['remaining_unknowns'] + ['dynamic receiver equality, registration success/lifetime and no overwrite',
                    'all writer serialization and full sequence wrap bound']))
    evidence['candidate_relations'] = matched
    evidence['original_report_sha256'] = digest_file(report_path)
    evidence['evidence_id'] = make_id('ENTRY_RELATIONS', {key: value for key, value in evidence.items() if key != 'evidence_id'})
    return evidence
