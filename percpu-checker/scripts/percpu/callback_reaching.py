"""有界跨帧对象、回调赋值到达和生命周期解释；所有结论仅适用于列出的条件轨迹。"""
from collections import defaultdict
from copy import deepcopy
import json

from percpu.phi_inputs import normalize_phi_inputs
from percpu.scalar_values import compile_value
from percpu.predicates import PredicateError
from percpu.smt import solve


def object_key(value):
    """SSA 描述只作为帧内键，不能跨函数按参数编号或文本合并。"""
    return json.dumps(value, sort_keys=True)


class CallbackReaching:
    """直接调用进入独立帧并绑定实参；未知别名、释放效应和预算均保留缺口。"""

    def __init__(self, events, solver, depth=6, steps=1024, paths=128):
        """限制每个根的展开成本，重复定义和外部未知函数不隐式选取。"""
        self.solver = solver
        self.depth = depth
        self.steps = steps
        self.paths = paths
        self.functions = {}
        self.names = defaultdict(list)
        self.callers = defaultdict(list)
        for event in events:
            if event.get('kind') == 'function':
                key = event['function_id'], event['module_id']
                self.functions[key] = event
                self.names[event['function']].append(event)
            elif event.get('kind') == 'call_edge':
                self.callers[event.get('callee_id')].append(event)
        self.serial = 0
        self.immutable = {id(function): function for function in self.functions.values()}

    def clone(self, state):
        """不可变函数事实跨分支共享，只复制当前状态和调用帧。"""
        return deepcopy(state, self.immutable.copy())

    def enqueue(self, pending, state, gaps):
        """分支和条件赋值共用队列预算，不能绕过路径上限。"""
        if len(pending) < self.paths:
            pending.append(state)
        else:
            gaps.add('CALLBACK_PATH_BUDGET')

    def value(self, node, frame):
        """常量目标有符号作用域；未知 SSA 不被视为与其他对象必然不同。"""
        kind = node.get('kind')
        if kind == 'FUNCTION':
            return ('FUNCTION', node['name'], frame['function']['module_id'] if node.get('local') else 'external')
        if kind in ('UNDEF', 'POISON'):
            return ('UNKNOWN', frame['id'], kind)
        if kind == 'NULL':
            return ('NULL',)
        key = object_key(node)
        fallback = ('OBJECT', frame['id'], key) if kind == 'LOCAL_SSA' else ('UNKNOWN', frame['id'], key)
        return frame['values'].get(key, fallback)

    def frame(self, function, arguments=None, return_to=None):
        """为一次实际调用生成新帧，返回对象通过调用点绑定回父帧。"""
        self.serial += 1
        return dict(id=f'frame{self.serial}', function=function, block=0, step=0, visited={0},
                    values={object_key(dict(kind='PARAMETER', index=index)): value for index, value in (arguments or {}).items()},
                    snapshots={}, call_results={}, phi_snapshots={}, predecessor=None, return_to=return_to)

    def bind_pointer_phis(self, state, frame, block):
        """在任何结果写回前求值全部输入，保留当前路径的前驱、快照及调用来源。"""
        updates = []
        for phi in block.get('pointer_phis', []):
            selected, normalization = normalize_phi_inputs(phi['incoming'], frame['predecessor'])
            incoming = [entry['value'] for entry in selected]
            node = incoming[0] if incoming else dict(kind='UNKNOWN')
            valid = len(incoming) == 1 and node.get('kind') not in ('UNDEF', 'POISON')
            if not valid:
                state['gaps'].add('POINTER_PHI_INPUT_MISSING_AMBIGUOUS_OR_UNDEFINED')
            value = self.value(node, frame) if valid else ('UNKNOWN', frame['id'], object_key(phi['result']))
            binding = dict(function=frame['function']['function'], function_id=frame['function']['function_id'],
                           module_id=frame['function']['module_id'], frame=frame['id'], block_index=frame['block'],
                           predecessor=frame['predecessor'], result=phi['result'], incoming=node, value=value,
                           incoming_call=deepcopy(frame['call_results'].get(object_key(node))),
                           input_valid=valid, normalization=normalization, runtime_instance_proven=False)
            updates.append((phi['result'], value, deepcopy(frame['snapshots'].get(object_key(node))), binding))
        for node, value, snapshot, binding in updates:
            key = object_key(node)
            frame['values'][key] = value
            frame['phi_snapshots'][key] = binding
            frame['snapshots'].pop(key, None)
            if snapshot is not None:
                frame['snapshots'][key] = snapshot
            if len(state['phis']) < self.steps:
                state['phis'].append(binding)
            else:
                state['gaps'].add('POINTER_PHI_RECORD_BUDGET')

    def switch_choices(self, step):
        """case 与 default 分开约束；未知 selector 仍分叉但不能产生完整证明。"""
        selector = step.get('selector')
        choices = []
        defaults = []
        for case in step['cases']:
            expression = dict(op='EQ', args=[selector, dict(constant_unsigned=case['value'], width=case['width'])], width=1) if selector else None
            condition = dict(kind='SCALAR', expression=expression) if selector and step.get('selector_parameter_only') else dict(kind='UNKNOWN', diagnostic_expression=expression)
            choices.append((condition, True, case['block']))
            if expression:
                defaults.append(dict(op='NE', args=expression['args'], width=1))
        if not step['cases']:
            condition = dict(kind='SCALAR', expression=dict(constant_unsigned='1', width=1))
        elif len(defaults) != len(step['cases']):
            condition = dict(kind='UNKNOWN')
        else:
            expression = defaults[0]
            for clause in defaults[1:]:
                expression = dict(op='BAND', args=[expression, clause], width=1)
            condition = dict(kind='SCALAR', expression=expression) if step.get('selector_parameter_only') else dict(kind='UNKNOWN', diagnostic_expression=expression)
        choices.append((condition, True, step['default_block']))
        return choices

    def condition(self, condition, state, required):
        """已知指针比较使用读取快照，标量条件使用帧隔离的位向量约束。"""
        frame = state['stack'][-1]
        if condition.get('kind') == 'POINTER_COMPARE':
            left = self.value(condition['left'], frame)
            right = self.value(condition['right'], frame)
            equal = True if left == right else False if left[0] == right[0] == 'FUNCTION' else None
            if equal is not None:
                return (equal == condition['equal']) == required
        elif condition.get('kind') == 'SCALAR':
            try:
                expression = compile_value(condition['expression'], 1, frame['id'], state['symbols'])
                clause = f'(= {expression} (_ bv1 1))'
                state['clauses'].append(clause if required else '(not ' + clause + ')')
                return True
            except (PredicateError, KeyError, TypeError, ValueError):
                pass
        state['gaps'].add('CONDITION_NOT_MODELED')
        return True

    def smt(self, state):
        """仅生成结构化表达式；SAT 不自动表示真实内核执行。"""
        text = '(set-logic QF_BV)\n'
        text += ''.join(f'(declare-fun {name} () (_ BitVec {width}))\n' for name, width in state['symbols'].values())
        return text + ''.join('(assert ' + clause + ')\n' for clause in state['clauses'])

    def invalidate(self, state, reason):
        """未知效应可能改写槽位或结束对象生命，不能继续继承旧的强事实。"""
        state['gaps'].add(reason)
        state['slots'].clear()
        for value in state['alive']:
            if state['alive'][value] != 'FREED':
                state['alive'][value] = 'UNKNOWN'

    def write(self, state, step, node):
        """已知不重叠字段可以保留；不同实参仍可能别名，不能当成互斥对象。"""
        frame = state['stack'][-1]
        if 'object' not in step:
            self.invalidate(state, 'WRITE_ADDRESS_OR_ATOMIC_EFFECT_UNKNOWN')
            return
        value = self.value(step['object'], frame)
        offset = step['offset']
        size = step['bytes']
        if value[0] != 'OBJECT':
            self.invalidate(state, 'WRITE_OBJECT_IDENTITY_UNKNOWN')
            return
        if state['alive'].get(value) == 'FREED':
            state['gaps'].add('WRITE_TO_FREED_OBJECT')
        for key in list(state['slots']):
            other, position = key
            if other != value:
                del state['slots'][key]
                state['gaps'].add('POSSIBLE_ALIAS_WRITE')
            elif position < offset + size and offset < position + frame['function']['callback_flow']['pointer_bytes']:
                del state['slots'][key]
        if size == frame['function']['callback_flow']['pointer_bytes'] and node:
            stored = self.value(node, frame)
            state['slots'][value, offset] = dict(value=stored, origin=dict(function=frame['function']['function'],
                frame=frame['id'], block_index=frame['block'], instruction_index=step['instruction_index'],
                object=value, offset=offset, object_type=step.get('object_type'), bytes=size))

    def resolve(self, state, step, target):
        """模块内定义优先精确绑定；跨模块必须是唯一外部定义。"""
        frame = state['stack'][-1]
        choices = self.names[target[1]]
        if target[2] != 'external':
            choices = [item for item in choices if item['module_id'] == target[2]]
        elif step.get('defined'):
            choices = [item for item in choices if item['module_id'] == frame['function']['module_id']]
        else:
            choices = [item for item in choices if item.get('function_linkage') == 'external']
        return choices[0] if len(choices) == 1 else None

    def matches_target(self, called, target):
        """回调名字必须连同符号作用域匹配，不合并不同模块的私有同名函数。"""
        if called[0] != 'FUNCTION' or called[1] != target:
            return False
        definitions = self.names[target]
        scopes = {item['module_id'] if item.get('function_linkage') == 'local' else 'external' for item in definitions}
        return called[2] in scopes if len(scopes) == 1 else not scopes and called[2] == 'external'

    def before_step(self, state, step):
        """默认不解释整数内存；联合分析在实际指令执行时绑定读取快照。"""
        return None

    def has_scalar_argument(self, argument):
        """通用分析只接受既有参数表达式，不消费专用诊断树。"""
        return 'expression' in argument

    def scalar_argument(self, state, argument):
        """默认实参只接受纯标量表达式；专用分析可绑定已执行的读取。"""
        return compile_value(argument['expression'], argument['width'], state['stack'][-1]['id'], state['symbols'])

    def bind_call(self, state, step, child):
        """扩展点只追加专用跨帧证据，不替代通用实参约束。"""
        return None

    def observe_exit(self, state, frame, step):
        """默认不观察函数退出；回滚分析在根帧返回前核对完整顺序。"""
        return None

    def returned(self, state, frame, step):
        """返回前保留当前帧，供专用分析绑定实际调用点的结果。"""
        return None

    def observe_call(self, state, step, target, arguments):
        """默认不额外观察调用；交接分析在副作用发生前保存参数和路径证据。"""
        return None

    def observe_write(self, state, step):
        """默认不观察普通写入；联合路径分析在写入副作用前保存选择证据。"""
        return None

    def observe_read(self, state, step, slot):
        """默认不记录普通字段读取；所有者分析在同一解释状态上提供专用观察。"""
        return None

    def observe(self, state, step, target, arguments):
        """记录回调入口的对象、赋值快照和生命周期，保持最终 verdict 为 Unknown。"""
        frame = state['stack'][-1]
        snapshot_node = step.get('dispatch_load', step['target'])
        snapshot = frame['snapshots'].get(object_key(snapshot_node))
        origins = []
        for value in arguments.values():
            if snapshot and snapshot['value'] == target and snapshot['origin']['object'] == value:
                origins.append(snapshot['origin'])
            elif value[0] == 'OBJECT':
                origins.extend(item['origin'] for (obj, _), item in state['slots'].items() if obj == value and item['value'] == target)
        lives = [state['alive'].get(value, 'UNKNOWN') for value in arguments.values() if value[0] != 'FUNCTION']
        query = self.smt(state)
        checked = solve(query, self.solver)
        gaps = set(state['gaps'])
        if not origins:
            gaps.add('NO_REACHING_ASSIGNMENT_FOR_CALLBACK_OBJECT')
        if not lives or any(value != 'ACTIVE' for value in lives):
            gaps.add('OBJECT_FREED_BEFORE_CALLBACK' if 'FREED' in lives else 'CALLBACK_OBJECT_LIFETIME_UNKNOWN')
        return dict(result=checked['result'], verdict='Unknown', retain_candidate=True,
                    evidence_status='PROVEN_IN_LISTED_CONDITIONAL_TRACE' if not gaps and checked['result'] == 'SAT' else 'Unknown',
                    callback=target[1], function=frame['function']['function'], frames=deepcopy(state['calls']),
                    reaching_assignments=origins, object_lifetimes=lives, coverage_gaps=sorted(gaps),
                    assumptions=['INITIAL_POINTER_ARGUMENTS_ARE_LIVE_OBJECTS', 'NO_CONCURRENT_SLOT_OR_LIFETIME_MUTATION',
                                 'VALID_DEFINED_NON_POISON_SSA_EXECUTION', 'EXACT_EXTERNAL_KFREE_CONTRACT_IF_USED',
                                 'VALID_HEAP_FREE_ARGUMENT_IF_KFREE_USED'],
                    smtlib=query, scalar_model=checked.get('model'))

    def run_root(self, root, target):
        """从列出的赋值函数展开有限调用轨迹；未到达、循环和超预算均不表示安全。"""
        first = self.frame(root)
        alive = {}
        for index in root.get('callback_flow', {}).get('pointer_parameters', []):
            value = ('OBJECT', first['id'], index)
            first['values'][object_key(dict(kind='PARAMETER', index=index))] = value
            alive[value] = 'ACTIVE'
        pending = [dict(stack=[first], slots={}, alive=alive, gaps=set(), clauses=[], symbols={}, calls=[], phis=[])]
        observations = []
        transfers = []
        phi_bindings = []
        terminal_gaps = set()
        transitions = 0
        while pending and transitions < self.steps and len(observations) < self.paths:
            state = pending.pop()
            transitions += 1
            frame = state['stack'][-1]
            flow = frame['function'].get('callback_flow', {})
            if flow.get('status') != 'EXPORTED':
                terminal_gaps.add(flow.get('reason', 'CALLBACK_FLOW_NOT_EXPORTED'))
                continue
            block = flow['blocks'][frame['block']]
            if frame['step'] == 0:
                start = len(state['phis'])
                self.bind_pointer_phis(state, frame, block)
                for binding in state['phis'][start:]:
                    if len(phi_bindings) < self.steps:
                        phi_bindings.append(dict(binding, smtlib=self.smt(state), coverage_gaps=sorted(state['gaps'])))
                    else:
                        terminal_gaps.add('POINTER_PHI_AGGREGATE_RECORD_BUDGET')
            if frame['step'] >= len(block['steps']):
                terminal_gaps.add('MISSING_MODELED_TERMINATOR')
                continue
            step = block['steps'][frame['step']]
            frame['step'] += 1
            kind = step['kind']
            self.before_step(state, step)
            if kind == 'WRITE' and 'condition' in step:
                for required, name in [(True, 'true_value'), (False, 'false_value')]:
                    branch = self.clone(state)
                    if self.condition(step['condition'], branch, required):
                        self.write(branch, step, step.get(name))
                        self.enqueue(pending, branch, terminal_gaps)
                continue
            if kind == 'WRITE':
                observation = self.observe_write(state, step)
                if observation is not None:
                    observations.append(observation)
                self.write(state, step, step.get('value'))
            elif kind == 'LOAD':
                node = step['result']
                obj = self.value(step.get('object', {}), frame)
                slot = state['slots'].get((obj, step.get('offset')))
                if state['alive'].get(obj) == 'FREED':
                    state['gaps'].add('FREED_SLOT_READ')
                    slot = None
                frame['values'][object_key(node)] = slot['value'] if slot else ('UNKNOWN', frame['id'], object_key(node))
                if slot:
                    frame['snapshots'][object_key(node)] = deepcopy(slot)
                observation = self.observe_read(state, step, slot)
                if observation is not None:
                    observations.append(observation)
            elif kind == 'CALL':
                called = self.value(step['target'], frame)
                arguments = {item['index']: self.value(item['value'], frame) for item in step['pointer_arguments']}
                observation = self.observe_call(state, step, called, arguments)
                if observation is not None:
                    observations.append(observation)
                if step.get('result'):
                    frame['call_results'][object_key(step['result'])] = dict(
                        target=step['target'], block_index=frame['block'], instruction_index=step['instruction_index'],
                        result=step['result'], pointer_arguments=step['pointer_arguments'])
                if step.get('unsupported'):
                    self.invalidate(state, step['unsupported'])
                elif self.matches_target(called, target):
                    observations.append(self.observe(state, step, called, arguments))
                    self.invalidate(state, 'CALLBACK_BODY_EFFECT_NOT_EXPANDED')
                elif step.get('kfree_contract'):
                    value = arguments.get(0)
                    if value and value[0] == 'OBJECT':
                        state['alive'][value] = 'FREED'
                        for other in state['alive']:
                            if other != value and state['alive'][other] != 'FREED':
                                state['alive'][other] = 'UNKNOWN'
                                state['gaps'].add('POSSIBLE_ALIAS_FREE')
                        for obj, offset in list(state['slots']):
                            if obj != value:
                                del state['slots'][obj, offset]
                    else:
                        self.invalidate(state, 'FREE_OBJECT_IDENTITY_UNKNOWN')
                else:
                    function = self.resolve(state, step, called) if called[0] == 'FUNCTION' else None
                    if function and len(state['stack']) < self.depth:
                        child = self.frame(function, arguments, step.get('result'))
                        for argument in step.get('scalar_arguments', []):
                            if not self.has_scalar_argument(argument):
                                state['gaps'].add('SCALAR_CALL_ARGUMENT_UNKNOWN')
                                continue
                            try:
                                width = argument['width']
                                source = self.scalar_argument(state, argument)
                                destination = compile_value({key: argument[key] for key in ('parameter_index', 'width')}, width, child['id'], state['symbols'])
                                state['clauses'].append(f'(= {destination} {source})')
                            except (PredicateError, ValueError, KeyError, TypeError):
                                state['gaps'].add('SCALAR_CALL_BINDING_UNSUPPORTED')
                        transfer = dict(caller=frame['function']['function'], callee=function['function'],
                                        caller_function_id=frame['function']['function_id'],
                                        callee_function_id=function['function_id'],
                                        caller_frame=frame['id'], callee_frame=child['id'], pointer_bindings=arguments,
                                        block_index=frame['block'], instruction_index=step['instruction_index'],
                                        object_lifetimes={index: state['alive'].get(value, 'UNKNOWN') for index, value in arguments.items()},
                                        scope='LISTED_SSA_ARGUMENT_MAPPING_NOT_GLOBAL_ALIAS_OR_LIFETIME_PROOF')
                        state['calls'].append(transfer)
                        if len(transfers) < self.paths:
                            transfers.append(transfer)
                        else:
                            terminal_gaps.add('CALLBACK_TRANSFER_RECORD_BUDGET')
                        self.bind_call(state, step, child)
                        state['stack'].append(child)
                    else:
                        self.invalidate(state, 'CALL_DEPTH_BOUND' if function else 'UNKNOWN_CALL_MAY_WRITE_OR_FREE')
            elif kind in ('BRANCH', 'JUMP', 'SWITCH'):
                if kind == 'SWITCH':
                    choices = self.switch_choices(step)
                elif kind == 'BRANCH':
                    choices = [(step['condition'], True, step['true_block']), (step['condition'], False, step['false_block'])]
                else:
                    choices = [(None, True, step['block'])]
                for condition, required, destination in choices:
                    branch = self.clone(state)
                    if condition is not None and not self.condition(condition, branch, required):
                        continue
                    child = branch['stack'][-1]
                    if destination in child['visited']:
                        terminal_gaps.add('CALLBACK_CFG_LOOP_BOUND')
                        continue
                    child['visited'].add(destination)
                    child['predecessor'] = child['block']
                    child['block'] = destination
                    child['step'] = 0
                    self.enqueue(pending, branch, terminal_gaps)
                continue
            elif kind == 'INTEGER_LOAD':
                pass
            elif kind == 'RETURN':
                observation = self.observe_exit(state, frame, step)
                if observation is not None:
                    observations.append(observation)
                self.returned(state, frame, step)
                value = self.value(step.get('value', {}), frame)
                state['stack'].pop()
                if not state['stack']:
                    terminal_gaps.update(state['gaps'])
                    continue
                if frame['return_to']:
                    state['stack'][-1]['values'][object_key(frame['return_to'])] = value
            else:
                self.invalidate(state, 'UNSUPPORTED_CONTROL_OR_MEMORY_EFFECT')
            terminal_gaps.update(state['gaps'])
            self.enqueue(pending, state, terminal_gaps)
        if pending:
            terminal_gaps.add('CALLBACK_STEP_OR_OBSERVATION_BUDGET')
        if not observations:
            terminal_gaps.add('NO_CALLBACK_OBSERVED_WITHIN_SUPPORTED_TRACES')
        return dict(root=root['function'], root_function_id=root['function_id'], root_module_id=root['module_id'],
                    result='Unknown', infer_context=False, transitions=transitions, observations=observations,
                    pointer_phi_bindings=phi_bindings, object_transfers=transfers,
                    coverage_gaps=sorted(terminal_gaps), complete_caller_coverage=False)

    def check(self, evidence, target, *, root_limit=8, caller_depth=3):
        """只从真实赋值函数开始，不以字段布局连接互不相关的调用帧。"""
        keys = sorted({(item['function_id'], item['module_id']) for item in evidence['assignments']})
        seen = set(keys)
        pending = [(key, 0) for key in keys]
        while pending and len(keys) <= root_limit:
            key, depth = pending.pop(0)
            if depth >= caller_depth:
                continue
            for edge in self.callers[key[0]]:
                if edge.get('callee_defined') and edge['module_id'] != key[1]:
                    continue
                definitions = [item for item in self.functions.values() if item['function_id'] == key[0]]
                if not edge.get('callee_defined') and len(definitions) != 1:
                    continue
                parent = edge['function_id'], edge['module_id']
                if parent not in seen and parent in self.functions:
                    seen.add(parent)
                    keys.append(parent)
                    pending.append((parent, depth + 1))
                    if len(keys) > root_limit:
                        break
        return dict(scope='BOUNDED_ASSIGNMENT_ROOTED_CROSS_FRAME_CALLBACK_TRACES', result='Unknown', infer_context=False,
                    depth_limit=self.depth, step_limit=self.steps, path_limit=self.paths,
                    root_limit=root_limit, caller_depth=caller_depth, root_budget_exceeded=len(keys) > root_limit,
                    roots=[self.run_root(self.functions[key], target) for key in keys[:root_limit] if key in self.functions])
