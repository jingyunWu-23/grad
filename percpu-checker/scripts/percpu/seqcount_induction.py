"""串行 seqcount 的版本归纳义务；完整回绕、实际写者串行化与内存序仍需独立证据。"""
from percpu.identity import make_id
from percpu.smt import solve


def invariant(clock, tags, written):
    """偶数阶段全字段已提交，奇数阶段逐字段记录当前事务是否已经写入。"""
    stable = '(= (mod ' + clock + ' 2) 0)'
    version = '(div ' + clock + ' 2)'
    committed = ['(= ' + tag + ' ' + version + ')' for tag in tags]
    changing = ['(= ' + tag + ' (ite ' + flag + ' (+ ' + version + ' 1) ' + version + '))' for tag, flag in zip(tags, written)]
    return '(and (>= ' + clock + ' 0) (ite ' + stable + ' (and ' + ' '.join(committed) + ') (and ' + ' '.join(changing) + ')))'


def query(declarations, assumptions, property_expression):
    """只查询归纳性质的否定是否可满足，UNSAT 不证明输入假设在真实程序中成立。"""
    return '(set-logic QF_LIA)\n' + declarations + ''.join('(assert ' + expression + ')\n' for expression in assumptions) + '(assert (not ' + property_expression + '))\n'


def snapshot_obligation(width=32, fields=3, no_wrap=True, retry=True):
    """任意单次读尝试用单调逻辑时钟表示；参数开关仅供合成拒绝测试。"""
    if type(width) is not int or not 2 <= width <= 64 or type(fields) is not int or not 1 <= fields <= 4:
        raise ValueError('SEQCOUNT_INDUCTION_WIDTH_OR_FIELD_BUDGET')
    modulus = 2 ** width
    declarations = '(declare-const begin Int)\n(declare-const end Int)\n'
    assumptions = ['(>= begin 0)', '(>= end begin)', '(= (mod begin 2) 0)']
    if no_wrap:
        assumptions.append('(< (- end begin) ' + str(modulus) + ')')
    if retry:
        assumptions.append('(= (mod begin ' + str(modulus) + ') (mod end ' + str(modulus) + '))')
    observed = []
    for index in range(fields):
        clock = 'read_clock_' + str(index)
        tag = 'observed_version_' + str(index)
        declarations += '(declare-const ' + clock + ' Int)\n(declare-const ' + tag + ' Int)\n'
        assumptions.extend(['(<= begin ' + clock + ')', '(<= ' + clock + ' end)',
                            '(=> (= (mod ' + clock + ' 2) 0) (= ' + tag + ' (div ' + clock + ' 2)))'])
        if index:
            assumptions.append('(<= read_clock_' + str(index - 1) + ' ' + clock + ')')
        observed.append('(= ' + tag + ' (div begin 2))')
    return query(declarations, assumptions, '(and (= begin end) ' + ' '.join(observed) + ')')


def induction_obligations(width=32, fields=3):
    """基态、开始、每字段写入、完整提交和成功读取分别建模，允许任意次串行事务。"""
    snapshot = snapshot_obligation(width, fields)
    tags = ['version_' + str(index) for index in range(fields)]
    written = ['written_' + str(index) for index in range(fields)]
    declarations = '(declare-const clock Int)\n'
    declarations += ''.join('(declare-const ' + tag + ' Int)\n' for tag in tags)
    declarations += ''.join('(declare-const ' + flag + ' Bool)\n' for flag in written)
    current = invariant('clock', tags, written)
    even = '(= (mod clock 2) 0)'
    odd = '(= (mod clock 2) 1)'
    zero = ['false'] * fields
    result = [dict(name='INITIAL_COMMITTED_STATE', smtlib=query('(declare-const epoch Int)\n', ['(>= epoch 0)'],
        invariant('(* 2 epoch)', ['epoch'] * fields, zero))),
        dict(name='BEGIN_SERIALIZED_TRANSACTION', smtlib=query(declarations, [current, even], invariant('(+ clock 1)', tags, zero)))]
    for index in range(fields):
        next_tags = list(tags)
        next_written = list(written)
        next_tags[index] = '(div (+ clock 1) 2)'
        next_written[index] = 'true'
        result.append(dict(name='WRITE_FIELD_' + str(index), smtlib=query(declarations, [current, odd], invariant('clock', next_tags, next_written))))
    result.append(dict(name='COMMIT_COMPLETE_TRANSACTION', smtlib=query(declarations, [current, odd] + written, invariant('(+ clock 1)', tags, zero))))
    result.append(dict(name='ACCEPTED_READ_NO_FULL_WRAP', smtlib=snapshot))
    return result


def prove_serialized_snapshots(solver, width=32, fields=3):
    """归纳义务全部 UNSAT 才给出条件结论；不输出 SAT 模型作为真实内核反例。"""
    obligations = []
    for obligation in induction_obligations(width, fields):
        checked = solve(obligation['smtlib'], solver)
        obligations.append(dict(obligation, result=checked['result'], reason=checked.get('reason')))
    proven = all(obligation['result'] == 'UNSAT' for obligation in obligations)
    result = dict(model='SERIALIZED_SEQCOUNT_VERSION_INDUCTION_V1',
        status='CONDITIONAL_INDUCTIVE_PROTOCOL_PROOF' if proven else 'UNKNOWN',
        result='UNSAT' if proven else 'Unknown', sequence_width=width, payload_fields=fields,
        scope='ANY_NUMBER_OF_SERIALIZED_COMPLETE_TRANSACTIONS_AND_DISCARDED_READ_ATTEMPTS_UNDER_DECLARED_CONTRACT',
        property='ACCEPTED_READS_HAVE_ONE_COMMITTED_PAYLOAD_VERSION', obligations=obligations,
        assumptions=['initial stable payload represents one committed version',
                     'same target object; writers serialized; each transaction increments sequence at begin/end and writes every payload field',
                     'ordered atomic field observations; failed attempts do not publish payload',
                     'accepted attempt begins at even sequence and accepts only unchanged sequence',
                     'logical sequence increments between begin and retry are strictly fewer than 2**sequence_width'],
        no_wrap_bound=dict(unit='SEQUENCE_INCREMENTS_DURING_ONE_ACCEPTED_READ_ATTEMPT', exclusive_limit=str(2 ** width),
                           equivalent_complete_transactions_exclusive_limit=str(2 ** (width - 1)), established_for_kernel=False),
        remaining_unknowns=['ALL_WRITERS_AND_SERIALIZATION', 'SEQUENCE_WRAP_BOUND_NOT_ESTABLISHED',
                            'MEMORY_ORDER_BEYOND_DECLARED_ORDERED_ACCESS_MODEL', 'ENTRY_OBJECT_AND_INITIAL_STATE_BINDING'],
        global_safety_proven=False, verdict='Unknown')
    result['proof_id'] = make_id('SEQCOUNT_INDUCTION', result)
    return result
