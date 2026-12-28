"""有界 owner 写到读的条件到达分析；帧内对象映射不冒充跨入口分配实例证明。"""
from copy import deepcopy

from percpu.callback_reaching import CallbackReaching
from percpu.ownership_model import validate_model
from percpu.smt import solve


class OwnerReaching(CallbackReaching):
    """复用保守内存解释器，在当前字段读取点核对接收对象与最近完整写入。"""

    def __init__(self, events, solver, model, **limits):
        """字段角色来自校验后的目标模型，不能仅按数字偏移识别 owner。"""
        super().__init__(events, solver, **limits)
        self.fields = model['fields']
        self.width = model['pointer_bytes']

    def observe_read(self, state, step, slot):
        """读取时只接受同对象同字段当前槽位；先前快照不能替代已被覆盖的内存。"""
        roles = [role for role, field in self.fields.items()
                 if role in ('skb_owner', 'socket_core', 'file_socket')
                 and step.get('object_type') == field['object_type'] and step.get('offset') == field['offset']]
        if not roles:
            return None
        frame = state['stack'][-1]
        receiver = self.value(step.get('object', {}), frame)
        gaps = set(state['gaps'])
        if frame['function']['callback_flow'].get('pointer_bytes') != self.width:
            gaps.add('OWNER_READ_POINTER_WIDTH_NOT_MATCHED')
        origin = slot['origin'] if slot else None
        if not origin:
            gaps.add('OWNER_NO_CURRENT_REACHING_WRITE')
        elif origin.get('object_type') != step.get('object_type') or origin.get('bytes') != self.width:
            gaps.add('OWNER_WRITE_TYPE_OR_WIDTH_NOT_MATCHED')
        if receiver[0] != 'OBJECT':
            gaps.add('OWNER_RECEIVER_MAPPING_UNKNOWN')
        if state['alive'].get(receiver) != 'ACTIVE':
            gaps.add('OWNER_RECEIVER_LIFETIME_UNKNOWN_OR_FREED')
        stored = slot['value'] if slot else None
        if stored is None or stored[0] not in ('OBJECT', 'NULL'):
            gaps.add('OWNER_STORED_VALUE_MAPPING_UNKNOWN')
        if stored and stored[0] == 'OBJECT' and state['alive'].get(stored) != 'ACTIVE':
            gaps.add('OWNER_STORED_OBJECT_LIFETIME_UNKNOWN_OR_FREED')
        query = self.smt(state)
        checked = solve(query, self.solver)
        complete = not gaps and checked['result'] == 'SAT'
        return dict(result=checked['result'], verdict='Unknown', retain_candidate=True, runtime_instance_proven=False,
                    evidence_status='PROVEN_IN_LISTED_CONDITIONAL_TRACE' if complete else 'Unknown',
                    pointer_phi_bindings=deepcopy(state['phis']), role=roles[0], function=frame['function']['function'], function_id=frame['function']['function_id'],
                    module_id=frame['function']['module_id'], frame=frame['id'], block_index=frame['block'],
                    instruction_index=step['instruction_index'], receiver=receiver, stored_value=stored,
                    reaching_write=deepcopy(origin), frames=deepcopy(state['calls']),
                    no_intervening_clobber_in_listed_trace=complete, coverage_gaps=sorted(gaps),
                    smtlib=query, scalar_model=checked.get('model'),
                    assumptions=['INITIAL_POINTER_ARGUMENTS_ARE_LIVE_OBJECTS', 'NO_CONCURRENT_SLOT_OR_LIFETIME_MUTATION',
                                 'VALID_DEFINED_NON_POISON_SSA_EXECUTION', 'EXACT_EXTERNAL_KFREE_CONTRACT_IF_USED'],
                    scope='SAME_MODELED_RECEIVER_IN_ONE_CONDITIONAL_CALL_TRACE_NOT_RUNTIME_ALLOCATION_IDENTITY')


def analyze_owner_reaching(events, model, config_hash, solver):
    """仅由实际写入函数及有限外层调用开始；预算和未覆盖路径必须显式保留。"""
    validated = validate_model(model, config_hash)
    if validated['result'] != 'VALIDATED_OWNER_FIELD_CONTRACT':
        return dict(result='Unknown', model_validation=validated, roots=[])
    engine = OwnerReaching(events, solver, model, steps=512, paths=32)
    assignments = []
    for function in engine.functions.values():
        for block in function.get('callback_flow', {}).get('blocks', []):
            for step in block['steps']:
                if step['kind'] == 'WRITE' and any(
                    role in ('skb_owner', 'socket_core', 'file_socket')
                    and step.get('object_type') == field['object_type'] and step.get('offset') == field['offset']
                    for role, field in engine.fields.items()):
                    assignments.append(dict(function_id=function['function_id'], module_id=function['module_id']))
    result = engine.check(dict(assignments=assignments), None, root_limit=32)
    result['scope'] = 'BOUNDED_OWNER_WRITE_ROOTED_CROSS_FRAME_CONDITIONAL_REACHING'
    result['model_validation'] = validated
    result['runtime_instance_proven'] = False
    result['verdict'] = 'Unknown'
    result['assignment_functions'] = len({(item['function_id'], item['module_id']) for item in assignments})
    # 通用解释器的无回调提示在这里指未观察到所支持的 owner 读取。
    for root in result['roots']:
        root['coverage_gaps'] = [
            'NO_OWNER_READ_OBSERVED_WITHIN_SUPPORTED_TRACES' if gap == 'NO_CALLBACK_OBSERVED_WITHIN_SUPPORTED_TRACES' else gap
            for gap in root['coverage_gaps']]
    return result
