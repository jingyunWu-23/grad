"""对四个优先 owner 读取逐点追溯接收对象，并核对入口到读取的有界 CFG 前缀。"""
from copy import deepcopy

from percpu.owner_reaching import OwnerReaching
from percpu.ownership_model import validate_model
from percpu.root_provenance import RootProvenance


PRIORITIES = ('skb_complete_tx_timestamp', 'skb_complete_wifi_ack', 'skb_tstamp_tx', 'inet_recvmsg')


def prefix_paths(function, target, width, limit=32, steps=256):
    """枚举入口到指定读取的结构前缀；分支可行性另由条件解释器核对。"""
    flow = function.get('callback_flow', {})
    pending = [(0, [], [], set())]
    paths = []
    gaps = set()
    transitions = 0
    while pending and len(paths) < limit and transitions < steps:
        block_index, effects, conditions, visited = pending.pop()
        transitions += 1
        if block_index in visited:
            gaps.add('OWNER_PREFIX_LOOP_BOUND')
            continue
        visited = visited | {block_index}
        block = flow['blocks'][block_index]
        for step in block['steps']:
            if block_index == target['block_index'] and step['instruction_index'] == target['step']['instruction_index']:
                paths.append(dict(conditions=conditions, interfering_effects=effects,
                                  no_clobber_between_entry_and_read=not effects,
                                  reaching_write_from_before_entry_proven=False))
                break
            if step['kind'] == 'WRITE':
                same = step.get('object') == target['step'].get('object') and 'object' in step
                offset = step.get('offset')
                size = step.get('bytes')
                overlap = offset is None or size is None or offset < target['step']['offset'] + width and target['step']['offset'] < offset + size
                if not same or overlap:
                    effects = effects + [dict(kind='WRITE', relation='SAME_RECEIVER_OVERLAP' if same else 'POSSIBLE_ALIAS_OR_UNKNOWN_ADDRESS',
                                              block_index=block_index, step=deepcopy(step))]
            elif step['kind'] == 'CALL':
                effects = effects + [dict(kind='CALL_MAY_WRITE_OR_FREE', block_index=block_index, step=deepcopy(step))]
            elif step['kind'] in ('BRANCH', 'JUMP'):
                choices = [(True, step['true_block']), (False, step['false_block'])] if step['kind'] == 'BRANCH' else [(None, step['block'])]
                for required, destination in choices:
                    clauses = conditions + [dict(condition=step['condition'], required=required)] if required is not None else conditions
                    pending.append((destination, effects, clauses, visited))
                break
            elif step['kind'] == 'RETURN':
                break
    if pending:
        gaps.add('OWNER_PREFIX_PATH_OR_STEP_BUDGET')
    if not paths:
        gaps.add('OWNER_READ_NOT_REACHED_IN_PREFIX_ENUMERATION')
    return dict(scope='STRUCTURAL_CFG_PREFIX_NOT_BRANCH_FEASIBILITY_OR_PREENTRY_WRITE_PROOF',
                paths=paths, coverage_gaps=sorted(gaps), transitions=transitions,
                path_limit=limit, step_limit=steps,
                all_enumerated_prefixes_without_clobber=bool(paths) and not gaps and all(path['no_clobber_between_entry_and_read'] for path in paths))


class FocusedOwner(OwnerReaching):
    """只观察指定静态读取，其他 owner 读取不能耗尽该读取点的观察预算。"""

    def __init__(self, events, solver, model, target):
        """每个静态读取使用独立的解释器、调用帧及预算。"""
        super().__init__(events, solver, model, steps=512, paths=16)
        self.target = target

    def observe_read(self, state, step, slot):
        """匹配模块、函数、基本块和指令，不能按函数名或偏移合并读取。"""
        frame = state['stack'][-1]
        function = frame['function']
        if (function['function_id'], function['module_id'], frame['block'], step['instruction_index']) != self.target:
            return None
        return super().observe_read(state, step, slot)


def _analyze_validated(events, model, solver):
    """内部入口仅接收已校验模型；测试可用受控布局验证真实 IR 行为。"""
    provenance = RootProvenance(events)
    sites = []
    missing = []
    for name in PRIORITIES:
        functions = [item for item in provenance.functions.values() if item['function'] == name]
        if not functions:
            missing.append(name)
        for function in functions:
            found = False
            for block in function.get('callback_flow', {}).get('blocks', []):
                for step in block['steps']:
                    role = 'socket_core' if name == 'inet_recvmsg' else 'skb_owner'
                    field = model['fields'][role]
                    if step['kind'] != 'LOAD' or step.get('object_type') != field['object_type'] or step.get('offset') != field['offset']:
                        continue
                    found = True
                    key = function['function_id'], function['module_id']
                    receiver = step.get('object', {})
                    if receiver.get('kind') == 'PARAMETER':
                        endpoint = dict(address=dict(root=dict(function_id=key[0], module_id=key[1], parameter_index=receiver['index'])))
                        origins = provenance.origins(endpoint)
                    else:
                        origins = dict(origins=[dict(origin=provenance.opaque_origin(key, receiver, 0),
                                                     reason='OWNER_RECEIVER_SNAPSHOT_NOT_BOUND_TO_WRITE')], complete_caller_coverage=False)
                    target = key + (block['index'], step['instruction_index'])
                    engine = FocusedOwner(events, solver, model, target)
                    traces = engine.check(dict(assignments=[dict(function_id=key[0], module_id=key[1])]), None,
                                          root_limit=8, caller_depth=3)
                    for root in traces['roots']:
                        root['coverage_gaps'] = ['NO_TARGET_OWNER_READ_OBSERVED' if gap == 'NO_CALLBACK_OBSERVED_WITHIN_SUPPORTED_TRACES' else gap
                                                 for gap in root['coverage_gaps']]
                    sites.append(dict(function=name, function_id=key[0], module_id=key[1], role=role,
                                      block_index=block['index'], read=deepcopy(step), receiver_origins=origins,
                                      entry_to_read=prefix_paths(function, dict(block_index=block['index'], step=step), model['pointer_bytes']),
                                      conditional_traces=traces, result='Unknown', runtime_instance_proven=False,
                                      required=['PREENTRY_OWNER_WRITE_TO_RECEIVER_MAPPING', 'PATH_FEASIBILITY_AND_NO_INTERVENING_CLOBBER',
                                                'LIVE_ALLOCATION_EPOCH_AND_CONCURRENT_MUTATION_EVIDENCE']))
            if not found:
                missing.append(dict(function=name, module_id=function['module_id'], reason='TARGET_TYPED_READ_NOT_EXPORTED'))
    return dict(scope='READ_DIRECTED_RECEIVER_PROVENANCE_AND_BOUNDED_CONDITIONAL_PREFIXES',
                result='Unknown', verdict='Unknown', runtime_instance_proven=False, sites=sites, missing=missing)


def analyze_owner_focus(events, model, config_hash, solver):
    """公开入口先校验源码/配置/布局契约，分析后再次校验以拒绝来源漂移。"""
    validated = validate_model(model, config_hash)
    if validated['result'] != 'VALIDATED_OWNER_FIELD_CONTRACT':
        return dict(result='Unknown', model_validation=validated, sites=[])
    result = _analyze_validated(events, model, solver)
    result['model_validation'] = validate_model(model, config_hash)
    if result['model_validation'] != validated:
        return dict(result='Unknown', reason='OWNER_FOCUS_MODEL_CHANGED', sites=[])
    return result
