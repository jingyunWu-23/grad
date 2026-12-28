"""IDR 返回到 skb 丢弃实参的同路径绑定，根返回前核对失败清理顺序。"""
from copy import deepcopy

from percpu.joint_phi import JointPhiPaths
from percpu.idr_status import status_evidence
from percpu.smt import solve


DROP_ARGUMENTS = {'sk_skb_reason_drop': 1, 'kfree_skb': 0, 'consume_skb': 0}


class RollbackPaths(JointPhiPaths):
    """SSA 不被内存写入重定义；对象存活、槽位载荷与并发串行化另行保留缺口。"""

    def __init__(self, events, solver, write_target, failure_block=None, **limits):
        """保留真实写入作为源校验锚点，退出观察不复用发布点的停止条件。"""
        super().__init__(events, solver, write_target, **limits)
        self.failure_block = failure_block
        self.failure_prefix = {failure_block}
        function = self.functions[write_target[:2]]
        changed = True
        while changed:
            changed = False
            for block in function['callback_flow']['blocks']:
                if not block['steps'] or block['index'] in self.failure_prefix:
                    continue
                end = block['steps'][-1]
                destinations = [end['block']] if end['kind'] == 'JUMP' else [end['true_block'], end['false_block']] if end['kind'] == 'BRANCH' else []
                if end['kind'] == 'SWITCH':
                    destinations = [end['default_block']] + [case['block'] for case in end['cases']]
                if set(destinations) & self.failure_prefix:
                    self.failure_prefix.add(block['index'])
                    changed = True

    def allowed(self, function):
        """清理后的 RETURN 同样需要执行，不在首次丢弃或发布处截断。"""
        return {block['index'] for block in function.get('callback_flow', {}).get('blocks', [])}

    def enqueue(self, pending, state, gaps):
        """失败入口使用独立结构切片，尚未经过该块时只探索能到达它的前缀。"""
        frame = state['stack'][-1]
        if self.failure_block is not None and (frame['function']['function_id'], frame['function']['module_id']) == self.target[:2]:
            if self.failure_block not in frame['visited'] and frame['block'] not in self.failure_prefix:
                return
        super().enqueue(pending, state, gaps)

    def append_event(self, state, event):
        """每条路径独立有界记账；日志截断必须显式留缺口。"""
        records = state.setdefault('rollback_events', [])
        if len(records) >= 128:
            state['gaps'].add('ROLLBACK_EVENT_BUDGET')
            return
        records.append(dict(event, order=len(records)))

    def observe_write(self, state, step):
        """普通写入仍由父解释器执行，发布点不会提前结束回滚路径。"""
        return None

    def condition(self, condition, state, required):
        """保存实际分支方向；NULL 约束只是所列前缀条件，不认证调用运行结果。"""
        accepted = super().condition(condition, state, required)
        if accepted:
            frame = state['stack'][-1]
            self.append_event(state, dict(kind='BRANCH', frame=frame['id'], block_index=frame['block'],
                                         condition=deepcopy(condition), required=required))
        return accepted

    def observe_call(self, state, step, target, arguments):
        """IDR 返回按实际帧/调用点标识；丢弃 API 使用各自真实 skb 参数序号。"""
        if target[0] != 'FUNCTION':
            return None
        frame = state['stack'][-1]
        name = target[1]
        if name == 'idr_remove' and step.get('result'):
            self.append_event(state, dict(kind='IDR_RETURN', frame=frame['id'],
                function_id=frame['function']['function_id'], module_id=frame['function']['module_id'],
                block_index=frame['block'], instruction_index=step['instruction_index'], result=step['result'],
                value=self.value(step['result'], frame), table=arguments.get(0), scalar_arguments=deepcopy(step['scalar_arguments'])))
        elif name == 'skb_clone' and step.get('result'):
            self.append_event(state, dict(kind='CLONE_CALL', frame=frame['id'], block_index=frame['block'],
                                         instruction_index=step['instruction_index'], result=step['result']))
        elif name in DROP_ARGUMENTS:
            index = DROP_ARGUMENTS[name]
            node = next((item['value'] for item in step['pointer_arguments'] if item['index'] == index), None)
            value = arguments.get(index)
            returns = [event for event in state.get('rollback_events', []) if event['kind'] == 'IDR_RETURN']
            direct = [event for event in returns if event['frame'] == frame['id'] and event['result'] == node]
            matching = direct or [event for event in returns if value and value[0] == 'OBJECT' and event['value'] == value]
            self.append_event(state, dict(kind='SKB_DROP', frame=frame['id'], block_index=frame['block'],
                instruction_index=step['instruction_index'], api=name, argument_index=index, argument_node=node, value=value,
                idr_return_orders=[event['order'] for event in matching],
                binding='SAME_SSA_RETURN' if len(direct) == 1 else 'SAME_MAPPED_SSA_VALUE' if len(matching) == 1 else 'Unknown',
                ssa_snapshot_unmodified=len(matching) == 1, runtime_instance_proven=False,
                payload_slot_proven=False, final_reference_release_proven=False, no_concurrent_clobber_proven=False))
        return None

    def returned(self, state, frame, step):
        """辅助体展开时更新返回映射；未展开调用只保留同一调用结果 SSA 身份。"""
        if len(state['stack']) > 1 and frame.get('return_to'):
            parent = state['stack'][-2]
            for event in state.get('rollback_events', []):
                if event['kind'] == 'IDR_RETURN' and event['frame'] == parent['id'] and event['result'] == frame['return_to']:
                    event['value'] = self.value(step.get('value', {}), frame)
        super().returned(state, frame, step)

    def observe_exit(self, state, frame, step):
        """仅根帧真正 RETURN 时输出完整前缀，缺少消费或错误对象不算回滚已闭环。"""
        if len(state['stack']) != 1:
            return None
        events = deepcopy(state.get('rollback_events', []))
        failed_clones = []
        for clone in [event for event in events if event['kind'] == 'CLONE_CALL' and event['frame'] == frame['id']]:
            for branch in [event for event in events if event['kind'] == 'BRANCH' and event['frame'] == clone['frame'] and event['order'] > clone['order']]:
                condition = branch['condition']
                if condition.get('kind') == 'POINTER_COMPARE' and condition['equal'] == branch['required']:
                    pair = [condition['left'], condition['right']]
                    if clone['result'] in pair and dict(kind='NULL') in pair:
                        failed_clones.append(dict(call_order=clone['order'], branch_order=branch['order']))
        bindings = [event for event in events if event['kind'] == 'SKB_DROP']
        idr_returns = [event for event in events if event['kind'] == 'IDR_RETURN']
        covered = 'ROLLBACK_EVENT_BUDGET' not in state['gaps'] and all(sum(event['idr_return_orders'] == [receipt['order']] for event in bindings) == 1 for receipt in idr_returns)
        idr_drops = [event for event in bindings if len(event['idr_return_orders']) == 1]
        null_tail = bool(idr_drops) and any(event['value'] == ('NULL',) and event['order'] > max(drop['order'] for drop in idr_drops) for event in bindings)
        query = self.smt(state)
        checked = solve(query, self.solver)
        return dict(function=frame['function']['function'], frame=frame['id'], result=checked['result'], smtlib=query,
                    events=events, drop_bindings=bindings, failed_clone_conditions=failed_clones,
                    integer_choices=deepcopy(list(frame['integer_choices'].values())), pointer_choices=deepcopy(state['phis']),
                    idr_returns_have_unique_drop=bool(idr_returns) and covered,
                    null_tail_drop_after_idr=null_tail,
                    rollback_structure_complete=bool(failed_clones) and bool(idr_returns) and covered and null_tail,
                    root_return_reached=True, return_value=self.value(step.get('value', {}), frame),
                    failure_block_seen=self.failure_block in frame['visited'] if self.failure_block is not None else None,
                    coverage_gaps=sorted(state['gaps']), value_bindings=deepcopy(state.get('value_bindings', [])),
                    verdict='Unknown', retain_candidate=True, runtime_instance_proven=False,
                    no_concurrent_clobber_proven=False, final_release_proven=False, payload_slot_proven=False)


def analyze_rollback_paths(events, model, config_hash, solver, producer_mode='auto'):
    """从源码校验后的发布函数派生 clone-NULL 失败块，最多八函数/八失败入口。"""
    if producer_mode not in ('auto', 'off'):
        raise ValueError('ROLLBACK_PRODUCER_MODE_INVALID')
    # 延迟导入避免调度子类与通用回滚解释器循环初始化。
    from percpu.producer_schedule import scheduled_roots
    evidence = status_evidence(events, model, config_hash)
    if evidence.get('model_validation', {}).get('result') != 'VALIDATED_HANDOFF_CONTRACT':
        return dict(result='Unknown', model_validation=evidence.get('model_validation'), roots=[])
    anchors = {}
    for item in evidence['records']:
        if item['memory']['kind'] == 'WRITE':
            anchors.setdefault((item['function_id'], item['module_id']), item)
    roots = []
    producers = []
    for identity, item in list(anchors.items())[:8]:
        target = identity + (item['block_index'], item['memory']['instruction_index'])
        probe = RollbackPaths(events, solver, target)
        function = probe.functions[identity]
        clone_nodes = [step['result'] for block in function['callback_flow']['blocks'] for step in block['steps']
                       if step['kind'] == 'CALL' and step['target'].get('name') == 'skb_clone' and step.get('result')]
        failures = set()
        for block in function['callback_flow']['blocks']:
            if not block['steps'] or block['steps'][-1]['kind'] != 'BRANCH':
                continue
            branch = block['steps'][-1]
            condition = branch['condition']
            if condition.get('kind') != 'POINTER_COMPARE':
                continue
            pair = [condition['left'], condition['right']]
            if dict(kind='NULL') in pair and any(node in pair for node in clone_nodes):
                failures.add(branch['true_block'] if condition['equal'] else branch['false_block'])
        for failure in sorted(failures)[:8]:
            engine = RollbackPaths(events, solver, target, failure_block=failure, paths=16, steps=4096)
            result = engine.run_root(engine.functions[identity], None)
            result.update(anchor=target, required_failure_block=failure, failure_input_budget_exceeded=len(failures) > 8)
            roots.append(result)
            if producer_mode == 'auto':
                producers.extend(scheduled_roots(events, solver, target, failure, function))
    return dict(producer_mode=producer_mode, producer_roots=producers, scope='SOURCE_BOUND_CLONE_NULL_TO_ROOT_RETURN_NOT_RUNTIME_ROLLBACK_PROOF', result='Unknown',
                model_validation=evidence['model_validation'], roots=roots, runtime_instance_proven=False,
                root_budget_exceeded=len(anchors) > 8)
