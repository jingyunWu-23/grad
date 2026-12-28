"""核对 ACK 初始化、调用守卫与退出释放的真实 IR 证据；不推断跨入口实例相等。"""
import hashlib
from pathlib import Path


SDATA_TYPE = 'struct.ieee80211_sub_if_data'
FUNCTION_SOURCES = {
    'ieee80211_if_add': 'net/mac80211/iface.c',
    'ieee80211_add_virtual_monitor': 'net/mac80211/iface.c',
    'ieee80211_free_hw': 'net/mac80211/main.c',
    'ieee80211_free_ack_frame': 'net/mac80211/main.c',
    'ieee80211_build_hdr': 'net/mac80211/tx.c',
    'ieee80211_report_used_skb': 'net/mac80211/status.c',
}


def successors(step):
    """仅接受完整导出的普通终结指令；未知终结不能伪装成退出。"""
    kind = step.get('kind')
    if kind == 'JUMP':
        return [step['block']]
    if kind == 'BRANCH':
        return [step['true_block'], step['false_block']]
    if kind == 'SWITCH':
        return [step['default_block']] + [item['block'] for item in step['cases']]
    if kind == 'CALL' and step.get('normal_cfg_terminator') == 'CALLBR' and step.get('normal_cfg_scope') == 'LLVM_NORMAL_CFG_ONLY':
        targets = step.get('normal_successors')
        if isinstance(targets, list) and targets and all(type(target) is int and target >= 0 for target in targets):
            return targets
        raise ValueError('ACK_CFG_TERMINATOR_UNSUPPORTED')
    if kind == 'RETURN':
        return []
    if kind == 'UNREACHABLE' and step.get('llvm_opcode') == 'unreachable' and step.get('scope') == 'LLVM_NORMAL_CFG_ONLY':
        return []
    raise ValueError('ACK_CFG_TERMINATOR_UNSUPPORTED')


class ControlGraph:
    """有限 CFG 可达与支配只说明结构必要条件，不代替路径可满足性。"""

    def __init__(self, function):
        """拒绝预算截断、重复块和不存在的后继，避免产生部分图上的支配事实。"""
        flow = function.get('callback_flow', {})
        if flow.get('status') != 'EXPORTED':
            raise ValueError('ACK_CFG_NOT_EXPORTED')
        blocks = flow.get('blocks', [])
        self.blocks = {block['index']: block for block in blocks}
        if not 0 < len(blocks) <= 256 or len(self.blocks) != len(blocks) or 0 not in self.blocks:
            raise ValueError('ACK_CFG_INVALID_BLOCKS')
        self.edges = {}
        for number, block in self.blocks.items():
            if not block['steps']:
                raise ValueError('ACK_CFG_EMPTY_BLOCK')
            self.edges[number] = successors(block['steps'][-1])
            if any(target not in self.blocks for target in self.edges[number]):
                raise ValueError('ACK_CFG_MISSING_SUCCESSOR')
        self.reachable = self.walk(0)
        self.dominators = {number: ({0} if number == 0 else set(self.reachable)) for number in self.reachable}
        changed = True
        while changed:
            changed = False
            for number in self.reachable - {0}:
                parents = [parent for parent in self.reachable if number in self.edges[parent]]
                common = set.intersection(*(self.dominators[parent] for parent in parents))
                updated = common | {number}
                if updated != self.dominators[number]:
                    self.dominators[number] = updated
                    changed = True

    def walk(self, start, blocked=None):
        """带禁止块的可达闭包可区分必要分支，不展开无界循环路径。"""
        pending = [start]
        visited = set()
        while pending:
            number = pending.pop()
            if number in visited or number == blocked:
                continue
            visited.add(number)
            pending.extend(self.edges[number])
        return visited

    def guards(self, target):
        """记录支配调用且仅一个后继能到达它的分支；未知条件照实保留。"""
        if target not in self.reachable:
            raise ValueError('ACK_TARGET_UNREACHABLE')
        result = []
        for number in sorted(self.dominators[target] - {target}):
            step = self.blocks[number]['steps'][-1]
            if step['kind'] != 'BRANCH':
                continue
            left = target in self.walk(step['true_block'], blocked=number)
            right = target in self.walk(step['false_block'], blocked=number)
            if left != right:
                result.append(dict(block_index=number, instruction_index=step['instruction_index'],
                                   required=left, condition=step['condition']))
        return result

    def precedes(self, first, second):
        """同块比较指令位置，跨块要求支配；不能把两个互斥分支排成时间顺序。"""
        left = first['block_index']
        right = second['block_index']
        if right not in self.reachable or left not in self.reachable:
            return False
        if left == right:
            return first['instruction_index'] < second['instruction_index']
        return left in self.dominators[right]


def sites(function, kind=None, target=None):
    """位置始终绑定真实函数身份，禁止跨函数按 SSA 文本相等合并。"""
    result = []
    for block in function.get('callback_flow', {}).get('blocks', []):
        for step in block['steps']:
            if kind and step['kind'] != kind:
                continue
            if target and step.get('target', {}).get('name') != target:
                continue
            result.append(dict(function=function['function'], function_id=function['function_id'],
                               module_id=function['module_id'], block_index=block['index'], **step))
    return result


def argument(call, number):
    """实参序号必须唯一；缺失或重复的导出不能产生对象事实。"""
    values = [item for item in call.get('pointer_arguments', []) if item['index'] == number]
    if len(values) != 1:
        raise ValueError('ACK_POINTER_ARGUMENT_MISSING_OR_DUPLICATED')
    return values[0]


def bound_function(events, name, source):
    """精确源码路径、唯一函数定义和 DWARF 校验和共同绑定静态证据。"""
    relative = FUNCTION_SOURCES[name]
    choices = [event for event in events if event.get('kind') == 'function' and event['function'] == name]
    if len(choices) != 1:
        raise ValueError('ACK_FUNCTION_MISSING_OR_AMBIGUOUS:' + name)
    function = choices[0]
    path = source / relative
    algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(function.get('source_checksum_kind'))
    if Path(function.get('source', '')).resolve() != path.resolve() or not algorithm:
        raise ValueError('ACK_FUNCTION_SOURCE_NOT_BOUND:' + name)
    if hashlib.new(algorithm, path.read_bytes()).hexdigest() != function.get('source_checksum'):
        raise ValueError('ACK_FUNCTION_SOURCE_CHANGED:' + name)
    ControlGraph(function)
    return function


def initializer_evidence(functions):
    """以真实读取的类型和偏移寻找参数写入，结构匹配不提升为跨入口到达。"""
    reader = functions['ieee80211_build_hdr']
    reads = [step for step in sites(reader, 'LOAD') if step.get('object_type') == SDATA_TYPE and
             step.get('object') == dict(kind='PARAMETER', index=0) and step.get('raw_address')]
    candidates = []
    for name in ('ieee80211_if_add', 'ieee80211_add_virtual_monitor'):
        function = functions[name]
        graph = ControlGraph(function)
        for write in sites(function, 'WRITE'):
            if write.get('object_type') != SDATA_TYPE or write.get('bytes') != 8 or write.get('value') != dict(kind='PARAMETER', index=0):
                continue
            matches = [read for read in reads if read['offset'] == write['offset']]
            if not matches or write['block_index'] not in graph.reachable:
                continue
            block = graph.blocks[write['block_index']]
            phis = [phi for phi in block.get('pointer_phis', []) if phi['result'] == write['object']]
            candidates.append(dict(writer=write, matching_reads=matches, object_phis=phis,
                                   necessary_guards=graph.guards(write['block_index']),
                                   result='SOURCE_BOUND_INITIALIZER_ROLE',
                                   allocation_instance_proven=False, write_reaches_read_proven=False,
                                   no_concurrent_clobber_proven=False))
    return candidates


def teardown_evidence(functions, table_offset):
    """核对退出表、迭代回调载荷和销毁顺序，不把 skb drop 当成必然最后引用。"""
    function = functions['ieee80211_free_hw']
    callback = functions['ieee80211_free_ack_frame']
    iterate = sites(function, 'CALL', 'idr_for_each')
    destroy = sites(function, 'CALL', 'idr_destroy')
    release = sites(function, 'CALL', 'wiphy_free')
    drops = sites(callback, 'CALL', 'sk_skb_reason_drop')
    if not all(len(items) == 1 for items in (iterate, destroy, release, drops)):
        raise ValueError('ACK_TEARDOWN_CALLS_MISSING_OR_AMBIGUOUS')
    first, second, last, drop = iterate[0], destroy[0], release[0], drops[0]
    raw = argument(first, 0)['raw_address']
    if raw != argument(second, 0)['raw_address'] or raw['byte_offset'] != table_offset or raw['base'] != dict(kind='PARAMETER', index=0):
        raise ValueError('ACK_TEARDOWN_TABLE_MISMATCH')
    if argument(first, 1)['value'] != dict(kind='FUNCTION', local=True, name=callback['function']):
        raise ValueError('ACK_TEARDOWN_CALLBACK_MISMATCH')
    if argument(drop, 1)['value'] != dict(kind='PARAMETER', index=1):
        raise ValueError('ACK_TEARDOWN_PAYLOAD_MISMATCH')
    graph = ControlGraph(function)
    if not graph.precedes(first, second) or not graph.precedes(second, last):
        raise ValueError('ACK_TEARDOWN_ORDER_NOT_ESTABLISHED')
    callback_graph = ControlGraph(callback)
    returns = sites(callback, 'RETURN')
    if not returns or any(not callback_graph.precedes(drop, site) for site in returns if site['block_index'] in callback_graph.reachable):
        raise ValueError('ACK_TEARDOWN_CALLBACK_CAN_SKIP_DROP')
    return dict(result='SOURCE_BOUND_TEARDOWN_ROLE', table_address=raw, iterator=first,
                callback_drop=drop, destroy=second, owner_release=last,
                iterator_before_destroy_before_release=True,
                all_exported_callback_returns_follow_drop=True,
                final_reference_proven=False, teardown_quiescence_proven=False,
                runtime_instance_proven=False)


def caller_evidence(functions):
    """保存生产和消费 API 的必要分支，完整可行性与调用效应继续单独判断。"""
    targets = [('ieee80211_build_hdr', 'ieee80211_store_ack_skb'),
               ('ieee80211_report_used_skb', 'skb_complete_wifi_ack')]
    result = []
    for name, target in targets:
        function = functions[name]
        graph = ControlGraph(function)
        for call in sites(function, 'CALL', target):
            result.append(dict(call=call, necessary_guards=graph.guards(call['block_index']),
                               scope='CFG_NECESSARY_GUARDS_NOT_FULL_PATH_FEASIBILITY',
                               full_call_conditions_proven=False))
    return result


def audit_ack_sources(events, source, table_offset):
    """三个证据组独立报告；任一缺失仍保存其他组，不生成安全或漏洞结论。"""
    report = dict(scope='REAL_IR_STATIC_ROLES_NOT_CAPTURE_AUTHENTICATION', verdict='Unknown',
                  runtime_instance_proven=False, no_concurrent_clobber_proven=False,
                  initializers=[], teardown=None, calls=[], diagnostics=[], source_bindings=[])
    if type(table_offset) is not int or table_offset < 0 or table_offset % 8:
        report['diagnostics'].append('ACK_TABLE_OFFSET_INVALID')
        return report
    functions = {}
    for name in FUNCTION_SOURCES:
        try:
            functions[name] = bound_function(events, name, Path(source))
            path = Path(source) / FUNCTION_SOURCES[name]
            report['source_bindings'].append(dict(function=name, path=str(path.resolve()),
                                                   sha256=hashlib.sha256(path.read_bytes()).hexdigest(),
                                                   source_checksum=functions[name]['source_checksum'],
                                                   source_checksum_kind=functions[name]['source_checksum_kind']))
        except (ValueError, KeyError, OSError) as error:
            report['diagnostics'].append(str(error))
    groups = [(['ieee80211_if_add', 'ieee80211_add_virtual_monitor', 'ieee80211_build_hdr'],
               'initializers', lambda: initializer_evidence(functions)),
              (['ieee80211_free_hw', 'ieee80211_free_ack_frame'],
               'teardown', lambda: teardown_evidence(functions, table_offset)),
              (['ieee80211_build_hdr', 'ieee80211_report_used_skb'],
               'calls', lambda: caller_evidence(functions))]
    for names, key, operation in groups:
        if all(name in functions for name in names):
            try:
                report[key] = operation()
            except (ValueError, KeyError, TypeError) as error:
                report['diagnostics'].append(str(error))
    return report
