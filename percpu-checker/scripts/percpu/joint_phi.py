"""整数状态字与 skb 指针 PHI 的同路径选择，不将结构选择升级为分配/并发证明。"""
from copy import deepcopy

from percpu.callback_reaching import CallbackReaching, object_key
from percpu.idr_status import status_evidence
from percpu.joint_bindings import JointValueBindings
from percpu.phi_inputs import normalize_phi_inputs
from percpu.predicates import PredicateError
from percpu.scalar_values import compile_value
from percpu.smt import solve


class JointPhiPaths(JointValueBindings, CallbackReaching):
    """每个发布写入独立切片；辅助调用保留未知副作用，所有选择共享一个前驱轨迹。"""

    def __init__(self, events, solver, target, **limits):
        """目标包含函数/模块/块/指令，禁止按字段名或偏移合并不同调用。"""
        self.carrier_filter = limits.pop('carrier_filter', None)
        super().__init__(events, solver, **limits)
        self.target = target
        self.allowed_cache = {}
        function = self.functions[target[:2]]
        memory = next(item for item in function['callback_flow']['blocks'][target[2]]['integer_memory'] if item['instruction_index'] == target[3])
        self.carrier_node = memory['raw_address']['base']
        phi = next((phi for block in function['callback_flow']['blocks'] for phi in block.get('pointer_phis', [])
                    if phi['result'] == self.carrier_node), None)
        inputs = {object_key(entry['value']): entry['value'] for entry in phi['incoming']} if phi else {}
        if self.carrier_filter is not None:
            inputs = {key: node for key, node in inputs.items() if key == object_key(self.carrier_filter)}
        self.carrier_join = next((block['index'] for block in function['callback_flow']['blocks'] if phi in block.get('pointer_phis', [])), None) if phi else None
        self.carrier_predecessors = {entry['predecessor'] for entry in phi['incoming'] if entry['value'] == self.carrier_filter} if phi else set()
        self.carrier_prefix = set(self.carrier_predecessors)
        reverse = {}
        for block in function['callback_flow']['blocks']:
            if block['index'] == self.carrier_join or not block['steps']:
                continue
            end = block['steps'][-1]
            destinations = [end['block']] if end['kind'] == 'JUMP' else [end['true_block'], end['false_block']] if end['kind'] == 'BRANCH' else []
            if end['kind'] == 'SWITCH':
                destinations = [end['default_block']] + [case['block'] for case in end['cases']]
            for destination in destinations:
                reverse.setdefault(destination, set()).add(block['index'])
        pending = list(self.carrier_prefix)
        while pending:
            for parent in reverse.get(pending.pop(), set()) - self.carrier_prefix:
                self.carrier_prefix.add(parent)
                pending.append(parent)
        self.carrier_inputs = inputs
        keys = sorted(inputs)
        self.group_limits = {key: self.paths // len(keys) + (index < self.paths % len(keys)) for index, key in enumerate(keys)} if keys else {}
        self.group_counts = {}
        self.group_results = {}
        self.group_skips = {}

    def frame(self, function, arguments=None, return_to=None):
        """整数快照和选择同样按实际调用帧隔离。"""
        result = super().frame(function, arguments, return_to)
        result.update(integer_values={}, integer_choices={})
        return result

    def resolve(self, state, step, target):
        """只展开唯一且大小有界的真实辅助体；其余调用继续保留未知副作用。"""
        function = super().resolve(state, step, target)
        if function and function.get('callback_flow', {}).get('status') == 'EXPORTED':
            count = sum(len(block['steps']) for block in function['callback_flow']['blocks'])
            if count <= 64 and len(function['callback_flow']['blocks']) <= 16:
                return function
        return None

    def allowed(self, function):
        """只保留可能到达目标块的结构前缀，循环和条件可行性仍由独立缺口表示。"""
        identity = function['function_id'], function['module_id']
        if identity != self.target[:2]:
            return {block['index'] for block in function.get('callback_flow', {}).get('blocks', [])}
        if identity not in self.allowed_cache:
            predecessors = {}
            for block in function.get('callback_flow', {}).get('blocks', []):
                if not block['steps']:
                    continue
                end = block['steps'][-1]
                destinations = [end['block']] if end['kind'] == 'JUMP' else [end['true_block'], end['false_block']] if end['kind'] == 'BRANCH' else []
                if end['kind'] == 'SWITCH':
                    destinations = [end['default_block']] + [case['block'] for case in end['cases']]
                for destination in destinations:
                    predecessors.setdefault(destination, set()).add(block['index'])
            reachable = {self.target[2]}
            pending = list(reachable)
            while pending:
                for parent in predecessors.get(pending.pop(), set()) - reachable:
                    reachable.add(parent)
                    pending.append(parent)
            self.allowed_cache[identity] = reachable
        return self.allowed_cache[identity]

    def carrier_group(self, frame):
        """按导出的载体输入表达式分组，不把分组解释成动态分配实例身份。"""
        binding = frame['phi_snapshots'].get(object_key(self.carrier_node))
        if not binding or not binding['input_valid']:
            return None
        key = object_key(binding['incoming'])
        return key if key in self.group_limits else None

    def run_root(self, root, target):
        """每个根重新计数；观察过、存在 SAT 和完整覆盖是三种不同状态。"""
        self.group_counts = {}
        self.group_results = {}
        self.group_skips = {}
        result = super().run_root(root, target)
        result['carrier_schedule'] = dict(strategy='PER_EXPORTED_CARRIER_QUOTA_DFS', groups=[
            dict(input_node=node, observation_limit=self.group_limits[key], observations=self.group_counts.get(key, 0),
                 results=self.group_results.get(key, {}), quota_skipped_prefixes=self.group_skips.get(key, 0),
                 all_paths_covered=False, allocation_epoch_proven=False)
            for key, node in self.carrier_inputs.items()],
            unobserved_groups=[node for key, node in self.carrier_inputs.items() if not self.group_counts.get(key)],
            all_paths_covered=False)
        return result

    def enqueue(self, pending, state, gaps):
        """观察即结束该发布点前缀；不可到达目标的退出路径不冒充安全结论。"""
        frame = state['stack'][-1]
        if state.get('joint_rejected') or state.get('joint_done') or frame['block'] not in self.allowed(frame['function']):
            return
        if self.carrier_filter is not None and (frame['function']['function_id'], frame['function']['module_id']) == self.target[:2]:
            # 进入辅助调用前按结构前驱剪枝，避免不属于该载体的昂贵分支耗尽独立预算。
            if frame['block'] == self.carrier_join and frame['predecessor'] not in self.carrier_predecessors:
                return
            if self.carrier_join not in frame['visited'] and frame['block'] not in self.carrier_prefix:
                return
        group = self.carrier_group(frame)
        if group is not None and self.group_counts.get(group, 0) >= self.group_limits[group]:
            gaps.add('JOINT_CARRIER_OBSERVATION_QUOTA')
            self.group_skips[group] = self.group_skips.get(group, 0) + 1
            return
        super().enqueue(pending, state, gaps)

    def snapshot(self, position, width, frame, state):
        """重复使用同一 SSA 读取值，不合并另一次同地址读取或另一帧的值。"""
        if position in frame['integer_values']:
            value, known = frame['integer_values'][position]
            if known != width:
                raise PredicateError('JOINT_SNAPSHOT_WIDTH_MISMATCH')
            return value
        flow = frame['function']['callback_flow']
        source = next((item for item in flow.get('integer_sources', [])
                       if (item['block_index'], item['instruction_index']) == position), None)
        if source and source['kind'] == 'PHI_SNAPSHOT':
            raise PredicateError('JOINT_PHI_NOT_BOUND_ON_SELECTED_PREDECESSOR')
        if source:
            state['gaps'].add('JOINT_INTEGER_CALL_RETURN_EFFECT_UNKNOWN')
        else:
            memory = next((item for item in flow['blocks'][position[0]].get('integer_memory', [])
                           if item['instruction_index'] == position[1] and item['kind'] == 'LOAD'), None)
            if memory is None or not memory['ordinary'] or memory['width'] != width:
                raise PredicateError('JOINT_READ_SNAPSHOT_NOT_EXPORTED_OR_NONORDINARY')
            state['gaps'].add('JOINT_MEMORY_SNAPSHOT_REQUIRES_OBJECT_AND_WRITE_BINDING')
        value = compile_value(dict(parameter_index=position[0] * 4096 + position[1], width=width), width,
                              frame['id'] + '/snapshot', state['symbols'])
        frame['integer_values'][position] = value, width
        return value

    def integer(self, node, frame, state, depth=0, budget=None):
        """局部位向量解释只接受已导出形状，不能扩大通用离线模型接口。"""
        budget = [128] if budget is None else budget
        if not isinstance(node, dict) or depth > 24 or not budget[0]:
            raise PredicateError('JOINT_INTEGER_EXPRESSION_BUDGET_OR_UNKNOWN')
        budget[0] -= 1
        width = node.get('width')
        if type(width) is not int or not 1 <= width <= 64:
            raise PredicateError('JOINT_INTEGER_WIDTH_INVALID')
        if set(node) == {'read_block_index', 'read_instruction_index', 'width'}:
            return self.snapshot((node['read_block_index'], node['read_instruction_index']), width, frame, state)
        if 'constant_unsigned' in node or 'parameter_index' in node:
            return compile_value(node, width, frame['id'], state['symbols'])
        args = node.get('args', [])
        op = node.get('op')
        if op in ('TRUNC', 'ZEXT', 'SEXT') and len(args) == 1:
            source_width = args[0]['width']
            value = self.integer(args[0], frame, state, depth + 1, budget)
            if op == 'TRUNC' and source_width > width:
                return f'((_ extract {width - 1} 0) {value})'
            if op != 'TRUNC' and source_width < width:
                cast = 'zero_extend' if op == 'ZEXT' else 'sign_extend'
                return f'((_ {cast} {width - source_width}) {value})'
            raise PredicateError('JOINT_CAST_WIDTH_INVALID')
        if op == 'SELECT' and len(args) == 3 and args[0].get('width') == 1 and all(arg.get('width') == width for arg in args[1:]):
            condition, left, right = [self.integer(arg, frame, state, depth + 1, budget) for arg in args]
            return f'(ite (= {condition} (_ bv1 1)) {left} {right})'
        operators = {'BAND': 'bvand', 'BOR': 'bvor', 'BXOR': 'bvxor', 'ADD': 'bvadd', 'SUB': 'bvsub',
                     'SHL': 'bvshl', 'LSHR': 'bvlshr', 'ASHR': 'bvashr', 'EQ': '=', 'NE': 'distinct',
                     'ULT': 'bvult', 'ULE': 'bvule', 'UGT': 'bvugt', 'UGE': 'bvuge',
                     'SLT': 'bvslt', 'SLE': 'bvsle', 'SGT': 'bvsgt', 'SGE': 'bvsge'}
        if op not in operators or len(args) != 2 or args[0].get('width') != args[1].get('width'):
            raise PredicateError('JOINT_INTEGER_OPERATION_UNSUPPORTED')
        comparison = op in ('EQ', 'NE', 'ULT', 'ULE', 'UGT', 'UGE', 'SLT', 'SLE', 'SGT', 'SGE')
        if width != (1 if comparison else args[0]['width']):
            raise PredicateError('JOINT_OPERATION_WIDTH_MISMATCH')
        if op in ('SHL', 'LSHR', 'ASHR') and ('constant_unsigned' not in args[1] or int(args[1]['constant_unsigned']) >= width):
            raise PredicateError('JOINT_SHIFT_AMOUNT_NOT_SUPPORTED')
        left, right = [self.integer(arg, frame, state, depth + 1, budget) for arg in args]
        value = f'({operators[op]} {left} {right})'
        return f'(ite {value} (_ bv1 1) (_ bv0 1))' if comparison else value

    def bind_pointer_phis(self, state, frame, block):
        """同一前驱同时绑定整数 PHI；结果提交前不污染其他输入的旧快照。"""
        super().bind_pointer_phis(state, frame, block)
        if self.carrier_filter is not None and (frame['function']['function_id'], frame['function']['module_id']) == self.target[:2]:
            binding = frame['phi_snapshots'].get(object_key(self.carrier_node))
            if binding and binding['input_valid'] and binding['incoming'] != self.carrier_filter:
                state['joint_rejected'] = True
        updates = []
        for phi in frame['function']['callback_flow'].get('integer_sources', []):
            if phi['kind'] != 'PHI_SNAPSHOT' or phi['block_index'] != frame['block']:
                continue
            selected_edges = [item for item in phi.get('incoming', []) if item['predecessor'] == frame['predecessor']]
            selected, normalization = normalize_phi_inputs(phi.get('incoming', []), frame['predecessor'])
            try:
                if len(selected) != 1:
                    raise PredicateError('JOINT_INTEGER_PHI_PREDECESSOR_MISSING_OR_AMBIGUOUS')
                expression = selected[0].get('expression')
                value = self.integer(expression, frame, state)
            except (PredicateError, KeyError, TypeError, ValueError, IndexError) as error:
                state['gaps'].add(str(error))
                expression = selected[0].get('expression') if selected else None
                value = compile_value(dict(parameter_index=phi['block_index'] * 4096 + phi['instruction_index'], width=phi['width']),
                                      phi['width'], frame['id'] + '/unknown-phi', state['symbols'])
            binding = dict(frame=frame['id'], block_index=frame['block'], instruction_index=phi['instruction_index'],
                           predecessor=frame['predecessor'], result=phi['result'], selected=deepcopy(selected), selected_edges=deepcopy(selected_edges),
                           normalization=normalization, expression=expression,
                           smt_value=value, width=phi['width'])
            updates.append(((phi['block_index'], phi['instruction_index']), value, binding))
        for position, value, binding in updates:
            frame['integer_values'][position] = value, binding['width']
            frame['integer_choices'][position] = binding

    def condition(self, condition, state, required):
        """能解释的整数条件与选择共享快照；未导出条件继续保留缺口。"""
        if condition.get('kind') == 'UNKNOWN' and condition.get('diagnostic_expression'):
            try:
                value = self.integer(condition['diagnostic_expression'], state['stack'][-1], state)
                clause = f'(= {value} (_ bv1 1))'
                state['clauses'].append(clause if required else '(not ' + clause + ')')
                return True
            except (PredicateError, KeyError, TypeError, ValueError, IndexError) as error:
                state['gaps'].add(str(error))
        return super().condition(condition, state, required)

    def observe_write(self, state, step):
        """保存同一执行前缀中的字值和载体选择；不把 SAT 升级为真实对象保护。"""
        frame = state['stack'][-1]
        function = frame['function']
        key = function['function_id'], function['module_id'], frame['block'], step['instruction_index']
        if key != self.target:
            return None
        # 已入队的同组前缀也须核对配额，避免栈中遗留状态透支另一组预算。
        group = self.carrier_group(frame)
        if group is not None and self.group_counts.get(group, 0) >= self.group_limits[group]:
            state['gaps'].add('JOINT_CARRIER_OBSERVATION_QUOTA')
            self.group_skips[group] = self.group_skips.get(group, 0) + 1
            state['joint_done'] = True
            return None
        memory = next(item for item in function['callback_flow']['blocks'][frame['block']]['integer_memory']
                      if item['instruction_index'] == step['instruction_index'])
        try:
            word = self.integer(memory.get('expression'), frame, state)
        except (PredicateError, KeyError, TypeError, ValueError, IndexError) as error:
            state['gaps'].add(str(error))
            word = None
        receiver_node = memory['raw_address']['base']
        receiver = self.value(receiver_node, frame)
        query = self.smt(state)
        checked = solve(query, self.solver)
        group = self.carrier_group(frame)
        if group is not None:
            self.group_counts[group] = self.group_counts.get(group, 0) + 1
            counts = self.group_results.setdefault(group, {})
            counts[checked['result']] = counts.get(checked['result'], 0) + 1
        state['joint_done'] = True
        return dict(function=function['function'], function_id=function['function_id'], module_id=function['module_id'],
                    block_index=frame['block'], instruction_index=step['instruction_index'], frame=frame['id'],
                    result=checked['result'], verdict='Unknown', retain_candidate=True, runtime_instance_proven=False,
                    carrier_group=group, word_value=word, receiver=receiver, carrier_phi=deepcopy(frame['phi_snapshots'].get(object_key(receiver_node))),
                    value_bindings=deepcopy(state.get('value_bindings', [])),
                    integer_choices=deepcopy(list(frame['integer_choices'].values())), pointer_choices=deepcopy(state['phis']),
                    coverage_gaps=sorted(state['gaps']), complete_exported_conditions=not state['gaps'], smtlib=query,
                    allocation_epoch_proven=False, no_concurrent_clobber_proven=False, final_release_proven=False,
                    required=['SAME_RUNTIME_CARRIER_REPLACEMENT_EPOCH', 'COMPLETE_CONCURRENT_WRITE_ORDER', 'FINAL_REFERENCE_RELEASE_EVENTS'])


def analyze_joint_paths(events, model, config_hash, solver):
    """只从校验后的真实状态字写入建立独立切片，预算耗尽必须显式保留。"""
    evidence = status_evidence(events, model, config_hash)
    if evidence.get('model_validation', {}).get('result') != 'VALIDATED_HANDOFF_CONTRACT':
        return dict(result='Unknown', model_validation=evidence.get('model_validation'), roots=[])
    writes = [item for item in evidence['records'] if item['memory']['kind'] == 'WRITE']
    roots = []
    for item in writes[:8]:
        target = item['function_id'], item['module_id'], item['block_index'], item['memory']['instruction_index']
        probe = JointPhiPaths(events, solver, target, steps=4096, paths=64)
        selections = list(probe.carrier_inputs.values()) or [None]
        # 辅助调用增多后，共享步骤预算可能饿死另一载体；各输入使用独立有界切片。
        for selection in selections[:8]:
            engine = JointPhiPaths(events, solver, target, steps=4096, paths=32 if selection else 64, carrier_filter=selection)
            root = engine.run_root(engine.functions[target[:2]], None)
            root.update(target=target, carrier_restriction=selection, carrier_input_budget_exceeded=len(selections) > 8)
            roots.append(root)
    return dict(scope='ONE_CFG_PREFIX_JOINT_INTEGER_AND_POINTER_SELECTION_NOT_RUNTIME_CLOSURE', result='Unknown',
                model_validation=evidence['model_validation'], runtime_instance_proven=False,
                target_budget_exceeded=len(writes) > 8, roots=roots)
