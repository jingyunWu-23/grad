"""同一有界执行前缀的调用返回、最近写入与读取快照；不推导真实并发安全。"""
from copy import deepcopy

from percpu.callback_reaching import object_key
from percpu.predicates import PredicateError


class JointValueBindings:
    """原始常量偏移单独记账；可能别名、部分覆盖、未知调用均破坏强绑定。"""

    def binding_record(self, state, **record):
        """来源记录有独立上限，超限不能静默视作完整证据。"""
        records = state.setdefault('value_bindings', [])
        if len(records) < 256:
            records.append(dict(record, runtime_instance_proven=False, no_concurrent_clobber_proven=False))
        else:
            state['gaps'].add('JOINT_VALUE_BINDING_RECORD_BUDGET')

    def address(self, state, raw):
        """按当前帧解析原始基址；未知、NULL 和已释放对象均不能建立来源绑定。"""
        if not raw:
            return None
        obj = self.value(raw['base'], state['stack'][-1])
        if obj[0] != 'OBJECT' or state['alive'].get(obj) == 'FREED':
            return None
        return obj, raw['byte_offset']

    def invalidate(self, state, reason):
        """清除当前内存强事实，已经执行过的 SSA 读取快照仍保留原值。"""
        state.setdefault('joint_memory', {}).clear()
        super().invalidate(state, reason)

    def has_scalar_argument(self, argument):
        """只有联合解释器允许实际读取和返回快照进入实参约束。"""
        return 'expression' in argument or 'diagnostic_expression' in argument

    def scalar_argument(self, state, argument):
        """实参可以来自当前帧已绑定读取，不能改用被调帧的同号参数。"""
        return self.integer(argument.get('diagnostic_expression', argument.get('expression')), state['stack'][-1], state)

    def bind_call(self, state, step, child):
        """调用点和返回宽度随实际新帧保存，递归/重复调用不会共享返回缓存。"""
        parent = state['stack'][-1]
        child['joint_return_site'] = (parent['block'], step['instruction_index'])
        child['joint_return_width'] = step.get('integer_result_width')

    def returned(self, state, frame, step):
        """仅在实际走到 RETURN 时回写调用者；未建模返回不生成强事实。"""
        if len(state['stack']) < 2:
            return
        parent = state['stack'][-2]
        width = frame.get('joint_return_width')
        record = dict(kind='CALL_RETURN', caller_frame=parent['id'], callee_frame=frame['id'],
                      function=frame['function']['function'], block_index=frame['block'],
                      instruction_index=step['instruction_index'], call_site=frame['joint_return_site'])
        if width:
            try:
                if step.get('integer_width') != width:
                    raise PredicateError('JOINT_CALL_RETURN_WIDTH_MISMATCH')
                value = self.integer(step.get('integer_expression'), frame, state)
                parent['integer_values'][frame['joint_return_site']] = value, width
                self.binding_record(state, **record, value=value, status='BOUND_IN_LISTED_PREFIX')
            except (PredicateError, KeyError, ValueError, TypeError) as error:
                state['gaps'].add(str(error))
        elif frame.get('return_to'):
            self.binding_record(state, **record, value=self.value(step.get('value', {}), frame), status='BOUND_POINTER_SSA_RETURN')

    def before_step(self, state, step):
        """整数读取在真实指令位置冻结；不能在后续写入后才回溯生成旧值。"""
        frame = state['stack'][-1]
        if step['kind'] == 'CALL' and step.get('kfree_contract'):
            state.setdefault('joint_memory', {}).clear()
        if step['kind'] != 'INTEGER_LOAD':
            return
        position = frame['block'], step['instruction_index']
        memory = next(item for item in frame['function']['callback_flow']['blocks'][frame['block']]['integer_memory']
                      if item['instruction_index'] == step['instruction_index'])
        address = self.address(state, memory.get('raw_address')) if memory['ordinary'] else None
        slot = state.setdefault('joint_memory', {}).get(address)
        if slot and slot['kind'] == 'INTEGER' and slot['width'] == memory['width']:
            frame['integer_values'][position] = slot['value'], slot['width']
            self.binding_record(state, kind='READ_FROM_WRITE', frame=frame['id'], position=position,
                                object=address[0], offset=address[1], write=deepcopy(slot['origin']), no_intervening_clobber_in_listed_prefix=True,
                                value=slot['value'], status='BOUND_IN_LISTED_PREFIX')
        else:
            try:
                self.snapshot(position, memory['width'], frame, state)
            except (PredicateError, KeyError, ValueError, TypeError) as error:
                state['gaps'].add(str(error))

    def observe_read(self, state, step, slot):
        """原始指针槽同样保留最近写入；宽度/类型不同不能借位解释对象。"""
        frame = state['stack'][-1]
        address = self.address(state, step.get('raw_address'))
        raw = state.setdefault('joint_memory', {}).get(address)
        if raw and raw['kind'] == 'POINTER':
            frame['values'][object_key(step['result'])] = raw['value']
            self.binding_record(state, kind='POINTER_READ_FROM_WRITE', frame=frame['id'],
                                position=(frame['block'], step['instruction_index']), object=address[0], offset=address[1],
                                write=deepcopy(raw['origin']), value=raw['value'], status='BOUND_IN_LISTED_PREFIX')
        return None

    def write(self, state, step, node):
        """先求旧读取表达式，再失效覆盖区间；不同对象 SSA 仍可能别名。"""
        frame = state['stack'][-1]
        memory = state.setdefault('joint_memory', {})
        address = self.address(state, step.get('raw_address'))
        size = step.get('raw_bytes')
        candidate = None
        integer = next((item for item in frame['function']['callback_flow']['blocks'][frame['block']].get('integer_memory', [])
                        if item['instruction_index'] == step['instruction_index'] and item['kind'] == 'WRITE'), None)
        if integer and integer['ordinary']:
            try:
                candidate = dict(kind='INTEGER', width=integer['width'], value=self.integer(integer.get('expression'), frame, state))
            except (PredicateError, KeyError, ValueError, TypeError):
                pass
        elif step.get('raw_value') and 'condition' not in step:
            candidate = dict(kind='POINTER', width=frame['function']['callback_flow']['pointer_bytes'] * 8,
                             value=self.value(step['raw_value'], frame))
        if address is None or type(size) is not int:
            memory.clear()
        else:
            for old in list(memory):
                previous = memory[old]
                if old[0] != address[0] or old[1] < address[1] + size and address[1] < old[1] + previous['bytes']:
                    del memory[old]
            if candidate:
                candidate.update(bytes=size, origin=dict(function_id=frame['function']['function_id'],
                    module_id=frame['function']['module_id'], frame=frame['id'], block_index=frame['block'],
                    instruction_index=step['instruction_index']))
                memory[address] = candidate
        # 通用指针分析仍运行，原始地址账本不删除已有的类型和生命周期缺口。
        saved = deepcopy(memory)
        super().write(state, step, node)
        state['joint_memory'] = saved
