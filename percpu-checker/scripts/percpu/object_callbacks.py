"""动态回调槽的条件化对象绑定；不把字段布局相同当作跨调用对象相同。"""


def callback_bindings(events, target):
    """保留赋值、覆盖及调用对象证据，所有跨帧关系均要求外部对象/时序证明。"""
    writes = []
    calls = []
    for event in events:
        if event.get('kind') != 'function':
            continue
        for fact in event.get('object_callbacks', []):
            record = dict(fact, function=event['function'], function_id=event['function_id'], module_id=event['module_id'])
            if fact['kind'] == 'SLOT_WRITE':
                writes.append(record)
            elif fact['kind'] in ('INDIRECT_CALL', 'GUARDED_DIRECT_CALL'):
                calls.append(record)
    assignments = [fact for fact in writes if fact.get('target') == target or target in fact.get('conditional_targets', [])]
    slots = {(fact['type'], fact['offset']) for fact in assignments}
    invocations = []
    for call in calls:
        if (call['type'], call['offset']) not in slots:
            continue
        # 同帧 SSA 等值只证明调用参数等于被读取槽的宿主，不证明此前赋值已到达。
        if call['kind'] == 'GUARDED_DIRECT_CALL' and call['target'] != target:
            continue
        if call.get('reaching_target') and call['reaching_target'] != target:
            continue
        same_object = call['object'] in call.get('pointer_arguments', [])
        invocations.append(dict(call, callback_argument_is_slot_object=same_object,
                                binding='GUARDED_TARGET_AND_SLOT_OBJECT' if same_object and call['kind'] == 'GUARDED_DIRECT_CALL' else 'LOCAL_REACHING_TARGET_AND_OBJECT' if same_object and call.get('reaching_target') == target else 'CONDITIONAL_SLOT_OBJECT_EQUALITY' if same_object else 'UNKNOWN_ARGUMENT_OBJECT',
                                result='Unknown', required=['SAME_DYNAMIC_OBJECT_AS_ASSIGNMENT', 'ASSIGNMENT_REACHES_CALL_WITHOUT_OVERWRITE',
                                                           'OBJECT_ALIVE_AT_CALL', 'DISPATCH_GUARDS_ALLOW_TARGET', 'CALLER_ENTRY_CONTEXT', 'NO_CONCURRENT_SLOT_MUTATION']))
    return dict(scope='CONDITIONAL_OBJECT_CALLBACK_EVIDENCE_ONLY', result='Unknown', infer_context=False,
                assignments=assignments, invocations=invocations,
                overwrites=[fact for fact in writes if (fact['type'], fact['offset']) in slots and fact not in assignments],
                coverage_gaps=['CROSS_FRAME_OBJECT_IDENTITY_UNPROVEN', 'ORDER_AND_OVERWRITE_UNPROVEN',
                               'DIRECT_DISPATCH_GUARDS_NOT_SOLVED', 'LAYOUT_MATCH_IS_NOT_ALIAS_PROOF'])
