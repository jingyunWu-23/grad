"""目标网络候选的 BH 前提、缓存对象角色与 FIB 失败后置条件审计。"""
import hashlib
from pathlib import Path

from percpu.ack_source_audit import ControlGraph, argument, sites


CACHE_USE = {'dst_cache_get', 'dst_cache_get_ip4', 'dst_cache_get_ip6', 'dst_cache_set_ip4', 'dst_cache_set_ip6'}
CACHE_APIS = CACHE_USE | {'dst_cache_init', 'dst_cache_destroy', 'dst_cache_reset_now'}
ALLOCATORS = {'pcpu_alloc_noprof', '__alloc_percpu', '__alloc_percpu_gfp'}
NULL = dict(kind='NULL')


def source_function(function, source):
    """函数必须来自当前源码树并通过 DWARF 校验；名字或旧扫描文件不能独立认证证据。"""
    # DWARF 校验和属于函数定义文件；内联头文件函数不能拿编译单元路径代替。
    filename = function.get('file')
    if filename:
        path = Path(filename)
        if not path.is_absolute():
            directory = Path(function.get('directory', ''))
            if not directory.is_absolute():
                raise ValueError('NETWORK_DEBUG_DIRECTORY_UNRESOLVED')
            path = directory / path
        path = path.resolve()
    else:
        path = Path(function.get('source', '')).resolve()
    root = Path(source).resolve()
    algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(function.get('source_checksum_kind'))
    if not path.is_relative_to(root) or not algorithm:
        raise ValueError('NETWORK_FUNCTION_SOURCE_NOT_BOUND')
    content = path.read_bytes()
    if hashlib.new(algorithm, content).hexdigest() != function.get('source_checksum'):
        raise ValueError('NETWORK_FUNCTION_SOURCE_CHANGED')
    if function.get('callback_flow', {}).get('pointer_bytes') != 8:
        raise ValueError('NETWORK_POINTER_LAYOUT_UNSUPPORTED')
    return dict(path=str(path), sha256=hashlib.sha256(content).hexdigest())


def address(call, index):
    """常量地址表达式只在所属调用帧内比较，不作为运行时分配身份。"""
    raw = argument(call, index).get('raw_address')
    if not raw or type(raw.get('byte_offset')) is not int or not isinstance(raw.get('base'), dict):
        raise ValueError('NETWORK_POINTER_ADDRESS_UNRESOLVED')
    return dict(base=raw['base'], byte_offset=raw['byte_offset'])


def field_key(step):
    """普通 typed 指针单元与原始地址都须匹配，缺少类型或宽度时不强绑定。"""
    if step.get('bytes') != 8 or not step.get('object_type') or 'object' not in step or 'offset' not in step:
        return None
    return dict(object=step['object'], object_type=step['object_type'], offset=step['offset'])


def null_guard(step, value):
    """返回被比较指针为 NULL 时的后继；未知比较不能充当 NULL 检查。"""
    condition = step.get('condition', {})
    if step.get('kind') != 'BRANCH' or condition.get('kind') != 'POINTER_COMPARE':
        return None
    pair = condition.get('left'), condition.get('right')
    if pair not in ((value, NULL), (NULL, value)) or type(condition.get('equal')) is not bool:
        return None
    return step['true_block'] if condition['equal'] else step['false_block']


def failure_field_summary(function):
    """复核共同返回 PHI 的每条非零边：分配失败写空或显式清理后置空。"""
    graph = ControlGraph(function)
    allocations = [step for step in sites(function, 'CALL') if step.get('target', {}).get('name') in ALLOCATORS]
    writes = sites(function, 'WRITE')
    publications = [(call, write) for call in allocations for write in writes if
                    write.get('value') == call.get('result') and field_key(write) and
                    write.get('object') == dict(kind='PARAMETER', index=1) and
                    write.get('object_type') == 'struct.fib_nh_common' and graph.precedes(call, write)]
    if len(publications) != 1:
        raise ValueError('FIB_PUBLICATION_NOT_UNIQUE')
    allocation, publication = publications[0]
    returns = sites(function, 'RETURN')
    if len(returns) != 1:
        raise ValueError('FIB_SHARED_RETURN_NOT_UNIQUE')
    returned = returns[0]
    reference = returned.get('integer_expression')
    expected = dict(read_block_index=returned['block_index'], width=32)
    if not isinstance(reference, dict) or reference.get('read_block_index') != expected['read_block_index'] or reference.get('width') != 32:
        raise ValueError('FIB_RETURN_PHI_NOT_BOUND')
    phis = [item for item in function['callback_flow'].get('integer_sources', []) if
            item['block_index'] == reference['read_block_index'] and item['instruction_index'] == reference.get('read_instruction_index') and
            item['kind'] == 'PHI_SNAPSHOT' and item['width'] == 32]
    if len(phis) != 1 or any(step['kind'] != 'RETURN' for step in graph.blocks[returned['block_index']]['steps']):
        raise ValueError('FIB_RETURN_PHI_OR_TAIL_EFFECT_UNSUPPORTED')
    incoming = phis[0].get('incoming', [])
    parents = {number for number in graph.reachable if returned['block_index'] in graph.edges[number]}
    if not incoming or {item['predecessor'] for item in incoming} != parents:
        raise ValueError('FIB_RETURN_PREDECESSOR_COVERAGE_INCOMPLETE')
    failures = []
    for item in incoming:
        expression = item.get('expression', {})
        if set(expression) != {'constant_unsigned', 'width'} or expression['width'] != 32:
            raise ValueError('FIB_FAILURE_RETURN_NOT_CONSTANT')
        value = int(expression['constant_unsigned'])
        if not 0 <= value < 2 ** 32:
            raise ValueError('FIB_FAILURE_RETURN_OUT_OF_RANGE')
        if value == 0:
            continue
        predecessor = item['predecessor']
        block = graph.blocks[predecessor]
        terminator = block['steps'][-1]
        clears = [step for step in writes if step['block_index'] == predecessor and
                  field_key(step) == field_key(publication) and step.get('value') == NULL]
        proof = None
        for clear in clears:
            # 清空之后若还有未知效应就不能生成返回后置条件。
            later = [step for step in block['steps'] if step['instruction_index'] > clear['instruction_index']]
            if all(step['kind'] in {'JUMP', 'BRANCH'} for step in later) and graph.precedes(publication, clear):
                proof = dict(kind='EXPLICIT_NULL_STORE', clear=clear)
        if proof is None and publication['block_index'] == predecessor:
            later = [step for step in block['steps'] if step['instruction_index'] > publication['instruction_index']]
            if null_guard(terminator, publication['value']) == returned['block_index'] and len(set(graph.edges[predecessor])) == 2 and all(step['kind'] == 'BRANCH' for step in later):
                proof = dict(kind='NULL_ALLOCATION_EDGE', publication=publication, branch=terminator)
        if proof is None:
            raise ValueError('FIB_FAILURE_FIELD_NULL_NOT_ESTABLISHED')
        failures.append(dict(predecessor=predecessor, return_unsigned=value, proof=proof))
    if not failures:
        raise ValueError('FIB_NO_FAILURE_RETURN_EDGES')
    return dict(result='SOURCE_BOUND_NORMAL_FAILURE_RETURNS_NULL_FIELD', publication=publication,
                allocation=allocation, field=field_key(publication), failure_edges=failures,
                scope='NORMAL_RETURN_AND_NO_UNLISTED_CONCURRENT_WRITE', no_concurrent_clobber_proven=False)


def release_null_summary(function, field):
    """只证明该字段读取为 NULL 时绕过对应 free；不省略其他字段的释放义务。"""
    graph = ControlGraph(function)
    loads = [step for step in sites(function, 'LOAD') if
             step.get('object') == dict(kind='PARAMETER', index=0) and
             step.get('object_type') == field['object_type'] and step.get('offset') == field['offset']]
    records = []
    for load in loads:
        for free in sites(function, 'CALL', 'free_percpu'):
            if argument(free, 0)['value'] != load['result']:
                continue
            terminator = graph.blocks[load['block_index']]['steps'][-1]
            target = null_guard(terminator, load['result'])
            later = [step for step in graph.blocks[load['block_index']]['steps'] if step['instruction_index'] > load['instruction_index']]
            if target is not None and all(step['kind'] == 'BRANCH' for step in later) and free['block_index'] not in graph.walk(target):
                records.append(dict(load=load, guard=terminator, free=free, null_successor=target,
                                    null_snapshot_skips_this_free=True))
    if len(records) != 1:
        raise ValueError('FIB_RELEASE_NULL_GUARD_NOT_UNIQUE')
    return records[0]


def cache_destroy_payloads(functions):
    """绑定销毁函数最终读取到 free 实参；入口旧快照不能代替释放前的新读取。"""
    records = []
    for function in functions.values():
        if function['function'] != 'dst_cache_destroy':
            continue
        graph = ControlGraph(function)
        for free in sites(function, 'CALL', 'free_percpu'):
            payload = argument(free, 0)['value']
            for load in sites(function, 'LOAD'):
                raw = load.get('raw_address', {})
                if load.get('result') != payload or raw.get('base') != dict(kind='PARAMETER', index=0) or not graph.precedes(load, free):
                    continue
                guards = graph.guards(free['block_index'])
                matches = []
                for guard in guards:
                    branch = graph.blocks[guard['block_index']]['steps'][-1]
                    target = null_guard(branch, payload)
                    if target is not None and free['block_index'] not in graph.walk(target):
                        matches.append(guard)
                records.append(dict(load=load, free=free, same_frame_payload_ssa=True,
                                    guard_matches_release_snapshot=bool(matches), matching_null_guards=matches,
                                    quiescence_proven=False, allocation_instance_proven=False))
    return records


def cache_audit(functions, events):
    """检查实际调用点 BH 下界与同帧缓存实参，不从 UNKNOWN 推断已启用 BH。"""
    edges = {(event['function_id'], event['module_id'], event['block_index'], event['instruction_index']): event for event in events if event['kind'] == 'call_edge'}
    calls = []
    pairs = []
    callbacks = []
    for key, function in functions.items():
        selected = [step for step in sites(function, 'CALL') if step.get('target', {}).get('name') in CACHE_APIS]
        if not selected:
            continue
        try:
            graph = ControlGraph(function)
        except (ValueError, KeyError) as error:
            graph = None
            graph_error = str(error)
        for call in selected:
            edge = edges.get((*key, call['block_index'], call['instruction_index']), {})
            api = call['target']['name']
            depth = edge.get('bh_min_depth')
            disabled = type(depth) is int and depth > 0 and edge.get('bh_state') == 'DISABLED'
            record = dict(call=call, cache_address=address(call, 0), requires_bh_disabled=api in CACHE_USE,
                          bh_at_this_call='LOCAL_DISABLED_EVIDENCE' if disabled else 'Unknown',
                          local_bh_depth=depth, infer_entry_context=False,
                          quiescence_proven=False, runtime_instance_proven=False)
            record['necessary_guards'] = graph.guards(call['block_index']) if graph else []
            if graph is None:
                record['control_gap'] = graph_error
            calls.append(record)
        if graph:
            for init in selected:
                if init['target']['name'] != 'dst_cache_init':
                    continue
                for destroy in selected:
                    if destroy['target']['name'] == 'dst_cache_destroy' and address(init, 0) == address(destroy, 0):
                        pairs.append(dict(initializer=init, destroy=destroy, same_frame_address_expression=True,
                                          init_dominates_destroy=graph.precedes(init, destroy),
                                          necessary_destroy_guards=graph.guards(destroy['block_index']),
                                          caller_success_or_failure_proven=False))
            for write in sites(function, 'WRITE'):
                target = write.get('value', {})
                if target.get('kind') != 'FUNCTION' or not field_key(write):
                    continue
                definitions = [item for identity, item in functions.items() if item['function'] == target['name'] and
                               (identity[1] == key[1] if target.get('local') else True)]
                if len(definitions) != 1:
                    continue
                for destroy in sites(definitions[0], 'CALL', 'dst_cache_destroy'):
                    for init in selected:
                        if init['target']['name'] == 'dst_cache_init' and address(init, 0) == address(destroy, 0):
                            callbacks.append(dict(assignment=write, callback_destroy=destroy, initializer=init,
                                                  result='STORED_CALLBACK_AND_FIELD_ROLE',
                                                  same_runtime_instance_proven=False, callback_activation_proven=False))
    return dict(calls=calls, same_frame_init_destroy=pairs, stored_destructor_roles=callbacks,
                destroy_payloads=cache_destroy_payloads(functions))


def fib_caller_roles(functions):
    """实际 common-init 参数 1 与 release 参数 0 按所属帧绑定，未知中间调用不吞掉。"""
    result = []
    for function in functions.values():
        initializers = sites(function, 'CALL', 'fib_nh_common_init')
        releases = sites(function, 'CALL', 'fib_nh_common_release')
        if not initializers or not releases:
            continue
        graph = ControlGraph(function)
        for init in initializers:
            for release in releases:
                if address(init, 1) != address(release, 0):
                    continue
                between = []
                reachable = graph.walk(init['block_index'])
                for step in sites(function, 'CALL'):
                    if step in (init, release) or step['block_index'] not in reachable:
                        continue
                    if step['block_index'] == init['block_index'] and step['instruction_index'] <= init['instruction_index']:
                        continue
                    if step['block_index'] == release['block_index'] and step['instruction_index'] >= release['instruction_index']:
                        continue
                    if release['block_index'] in graph.walk(step['block_index']):
                        between.append(dict(block_index=step['block_index'], instruction_index=step['instruction_index'], target=step['target']))
                result.append(dict(initializer=init, release=release, same_frame_argument_expression=True,
                                   init_dominates_release=graph.precedes(init, release),
                                   intervening_calls=between[:32], intervening_call_count=len(between),
                                   field_preserved_through_caller_proven=False,
                                   overall_verdict='Unknown'))
    return result


def audit_network_lifecycles(events, source, config_hash):
    """分别保存局部事实、返回后置条件和剩余缺口，不直接生成漏洞或安全结论。"""
    names = {}
    for event in events:
        if event.get('kind') == 'function':
            names.setdefault((event['function_id'], event['module_id']), []).append(event)
    functions = {}
    bindings = []
    diagnostics = []
    relevant_names = {'fib_nh_common_init', 'fib_nh_common_release'}
    extra_definitions = {'dst_cache_destroy'}
    for key, choices in names.items():
        function = choices[0]
        relevant = function['function'] in relevant_names | extra_definitions or any(step.get('target', {}).get('name') in CACHE_APIS | relevant_names for step in sites(function, 'CALL'))
        if not relevant:
            continue
        try:
            if len(choices) != 1:
                raise ValueError('NETWORK_FUNCTION_DEFINITION_AMBIGUOUS')
            binding = source_function(function, source)
            functions[key] = function
            bindings.append(dict(function_id=key[0], module_id=key[1], **binding))
        except (ValueError, KeyError, OSError) as error:
            diagnostics.append(dict(function=function['function'], reason=str(error)))
    report = dict(scope='FIXED_X86_NETWORK_STATIC_ROLE_AUDIT', config_hash=config_hash,
                  verdict='Unknown', confirmed_vulnerabilities=0,
                  source_bindings=bindings, diagnostics=diagnostics,
                  cache=dict(calls=[], same_frame_init_destroy=[], stored_destructor_roles=[], destroy_payloads=[]),
                  fib=dict(failure_summary=None, release_null_guard=None, callers=[]))
    try:
        report['cache'] = cache_audit(functions, events)
    except (ValueError, KeyError, TypeError) as error:
        diagnostics.append(dict(function='cache_audit', reason=str(error)))
    try:
        selected = {name: [item for item in functions.values() if item['function'] == name] for name in relevant_names}
        if any(len(items) != 1 for items in selected.values()):
            raise ValueError('FIB_COMMON_FUNCTIONS_MISSING_OR_AMBIGUOUS')
        summary = failure_field_summary(selected['fib_nh_common_init'][0])
        report['fib']['failure_summary'] = summary
        report['fib']['release_null_guard'] = release_null_summary(selected['fib_nh_common_release'][0], summary['field'])
        report['fib']['callers'] = fib_caller_roles(functions)
    except (ValueError, KeyError, TypeError) as error:
        diagnostics.append(dict(function='fib_audit', reason=str(error)))
    return report
