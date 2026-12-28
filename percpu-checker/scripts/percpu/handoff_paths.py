"""按真实前驱绑定 clone 指针 PHI 到 IDR 载荷，保留不同分配返回及路径/生命周期缺口。"""
from copy import deepcopy

from percpu.callback_reaching import CallbackReaching, object_key
from percpu.handoff_model import static_evidence
from percpu.smt import solve


class HandoffPaths(CallbackReaching):
    """从审阅源码中的插入函数出发，观察载荷输入，未知调用仍保守失效。"""

    def resolve(self, state, step, target):
        """本切片只核对调用返回的 SSA 选择，所有调用副作用保留 Unknown，不展开辅助体。"""
        return None

    def observe_call(self, state, step, target, arguments):
        """仅记录 IDR 插入前的指针选择，不从 API 名字推断分配成功或 refcount。"""
        if target[:2] != ('FUNCTION', 'idr_alloc'):
            return None
        frame = state['stack'][-1]
        payload = next((item['value'] for item in step['pointer_arguments'] if item['index'] == 1), None)
        if payload is None:
            return None
        binding = frame['phi_snapshots'].get(object_key(payload))
        query = self.smt(state)
        checked = solve(query, self.solver)
        return dict(result=checked['result'], verdict='Unknown', runtime_instance_proven=False,
                    function=frame['function']['function'], function_id=frame['function']['function_id'], module_id=frame['function']['module_id'],
                    frame=frame['id'], block_index=frame['block'], instruction_index=step['instruction_index'],
                    payload_node=payload, payload_value=arguments.get(1), selected_phi=deepcopy(binding),
                    pointer_phi_bindings=deepcopy(state['phis']), frames=deepcopy(state['calls']),
                    coverage_gaps=sorted(state['gaps']), smtlib=query,
                    source_branch_binding='SELECTED_EXPORTED_PREDECESSOR' if binding and binding['input_valid'] else 'Unknown',
                    branch_feasibility_proven=checked['result'] == 'SAT' and not any(
                        'CONDITION' in gap or 'SCALAR' in gap for gap in state['gaps']),
                    allocation_epoch_proven=False, no_intervening_clobber_proven=False,
                    required=['CLONE_SUCCESS_AND_OWNER_BRANCH_CONDITIONS', 'SAME_IDR_TABLE_AND_SLOT_GENERATION',
                              'LIVE_ALLOCATION_EPOCH_AND_CONCURRENT_ORDER'])


def analyze_handoff_paths(events, model, config_hash, solver):
    """只使用文件校验和绑定的实际插入点，每个函数独立保留有界路径。"""
    evidence = static_evidence(events, model, config_hash)
    if evidence.get('model_validation', {}).get('result') != 'VALIDATED_HANDOFF_CONTRACT':
        return dict(result='Unknown', model_validation=evidence.get('model_validation'), roots=[])
    engine = HandoffPaths(events, solver, depth=4, steps=512, paths=32)
    keys = sorted({(record['function_id'], record['module_id']) for record in evidence['records']
                   if record['step']['kind'] == 'CALL' and record['step'].get('target', {}).get('name') == 'idr_alloc'})
    return dict(scope='SELECTED_CLONE_PHI_INPUT_TO_IDR_NOT_RUNTIME_ALLOCATION_IDENTITY',
                result='Unknown', verdict='Unknown', runtime_instance_proven=False, model_validation=evidence['model_validation'],
                root_budget_exceeded=len(keys) > 8,
                roots=[engine.run_root(engine.functions[key], None) for key in keys[:8]])
