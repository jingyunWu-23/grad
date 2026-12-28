"""从 IDR 移除 ID 实参反向发现 PHI 调用返回输入，显式调度非零 ID 条件。"""
from percpu.rollback_paths import RollbackPaths
from percpu.smt import solve
from percpu.phi_inputs import normalize_phi_inputs


class ScheduledRollback(RollbackPaths):
    """限制真实 PHI 前驱，不为未知 ID 返回值合成成功数值或表载荷。"""

    def __init__(self, events, solver, anchor, failure, block, instruction, predecessor):
        """生产分支有独立预算；既有失败块及全局未知效应规则继续生效。"""
        super().__init__(events, solver, anchor, failure_block=failure, paths=16, steps=4096)
        self.producer_block = predecessor
        self.phi_position = block, instruction
        self.prefix = {predecessor}
        self.pruned_unsat = 0
        self.solver_checks = 0
        function = self.functions[anchor[:2]]
        changed = True
        while changed:
            changed = False
            for current in function['callback_flow']['blocks']:
                if not current['steps'] or current['index'] in self.prefix:
                    continue
                end = current['steps'][-1]
                destinations = [end['block']] if end['kind'] == 'JUMP' else [end['true_block'], end['false_block']] if end['kind'] == 'BRANCH' else []
                if end['kind'] == 'SWITCH':
                    destinations = [end['default_block']] + [case['block'] for case in end['cases']]
                if set(destinations) & self.prefix:
                    self.prefix.add(current['index'])
                    changed = True

    def enqueue(self, pending, state, gaps):
        """生产调用尚未执行时只保留能到达它的结构前缀。"""
        frame = state['stack'][-1]
        if (frame['function']['function_id'], frame['function']['module_id']) == self.target[:2]:
            if self.producer_block not in frame['visited'] and frame['block'] not in self.prefix:
                return
        super().enqueue(pending, state, gaps)

    def infeasible(self, state):
        """求解调用也有上限；耗尽后保留路径与缺口，不把 Unknown 当成 UNSAT。"""
        if self.solver_checks >= 512:
            state['gaps'].add('PRODUCER_SOLVER_CHECK_BUDGET')
            return False
        self.solver_checks += 1
        if solve(self.smt(state), self.solver)['result'] == 'UNSAT':
            self.pruned_unsat += 1
            return True
        return False

    def condition(self, condition, state, required):
        """本定向诊断提前剔除已编码 UNSAT 前缀，不能据此声称覆盖所有真实条件。"""
        accepted = super().condition(condition, state, required)
        if accepted and self.infeasible(state):
            return False
        return accepted

    def bind_pointer_phis(self, state, frame, block):
        """进入汇合块后再次核对实际整数 PHI 前驱，不能只凭经过调用判成功。"""
        super().bind_pointer_phis(state, frame, block)
        if (frame['function']['function_id'], frame['function']['module_id']) == self.target[:2] and block['index'] == self.phi_position[0]:
            choice = frame['integer_choices'].get(self.phi_position)
            if choice is None or choice['predecessor'] != self.producer_block or len(choice['selected']) != 1:
                state['joint_rejected'] = True
            else:
                # 清理非零 ID 是显式切片前提，不能改写未知调用返回或合成槽位成功事件。
                state['clauses'].append(f"(not (= {choice['smt_value']} (_ bv0 {choice['width']})))")
                if self.infeasible(state):
                    state['joint_rejected'] = True


def read_references(node):
    """只沿结构化诊断表达式查找引用，不从 SSA 文本或函数名猜位置。"""
    if not isinstance(node, dict):
        return set()
    if set(node) == {'read_block_index', 'read_instruction_index', 'width'}:
        return {(node['read_block_index'], node['read_instruction_index'])}
    # 只穿过保零且不截断的扩展；掩码、加减、截断后的非零不等价于输入非零。
    args = node.get('args', [])
    if node.get('op') in ('ZEXT', 'SEXT') and len(args) == 1 and type(args[0].get('width')) is int and type(node.get('width')) is int and args[0]['width'] < node['width']:
        return read_references(args[0])
    return set()


def producer_inputs(function):
    """ID 实参的 PHI 输入须直接来自真实调用返回；重复/歧义和宽度不符不合并。"""
    flow = function['callback_flow']
    sources = {(source['block_index'], source['instruction_index']): source for source in flow.get('integer_sources', [])}
    references = set()
    for block in flow['blocks']:
        for step in block['steps']:
            if step['kind'] == 'CALL' and step['target'].get('name') == 'idr_remove':
                for argument in step['scalar_arguments']:
                    if argument['parameter_index'] == 1:
                        references.update(read_references(argument.get('diagnostic_expression', argument.get('expression'))))
    selections = []
    for position in sorted(references):
        phi = sources.get(position)
        if not phi or phi['kind'] != 'PHI_SNAPSHOT':
            continue
        for incoming in phi['incoming']:
            selected, _ = normalize_phi_inputs(phi['incoming'], incoming['predecessor'])
            if len(selected) != 1:
                continue
            expression = incoming.get('expression', {})
            if set(expression) != {'read_block_index', 'read_instruction_index', 'width'}:
                continue
            call = sources.get((expression['read_block_index'], expression['read_instruction_index']))
            if call and call['kind'] == 'CALL_RETURN' and call['width'] == phi['width'] == expression['width']:
                selection = dict(block=position[0], instruction=position[1], predecessor=incoming['predecessor'], producer_call=call)
                if selection not in selections:
                    selections.append(selection)
    return selections


def scheduled_roots(events, solver, anchor, failure, function):
    """每个生产输入独立预算；输出条件选择、求解预算与被截断输入数。"""
    selections = producer_inputs(function)
    roots = []
    for selection in selections[:8]:
        engine = ScheduledRollback(events, solver, anchor, failure, selection['block'], selection['instruction'], selection['predecessor'])
        result = engine.run_root(engine.functions[anchor[:2]], None)
        result.update(anchor=anchor, required_failure_block=failure,
                      required_phi={key: selection[key] for key in ('block', 'instruction', 'predecessor')},
                      producer_call=selection['producer_call'], require_nonzero_id=True,
                      pruned_unsat_prefixes=engine.pruned_unsat, solver_checks=engine.solver_checks,
                      solver_check_limit=512, producer_input_budget_exceeded=len(selections) > 8)
        roots.append(result)
    return roots
