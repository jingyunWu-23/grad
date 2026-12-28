"""逐项记录已解决的局部义务，入口覆盖和全局安全不能由局部协议结果替代。"""
from percpu.identity import make_id


def bound_multi_transaction_proof(audit):
    """只接受本机归纳模型及与当前真实区间完全相同的资源/站点绑定。"""
    proof = audit.get('multi_transaction_proof', {})
    regions = audit.get('ir_regions', {})
    if regions.get('status') != 'BOUND_ACTUAL_IR_REGIONS' or proof.get('model') != 'SERIALIZED_SEQCOUNT_VERSION_INDUCTION_V1' or proof.get('result') != 'UNSAT' or proof.get('status') != 'CONDITIONAL_INDUCTIVE_PROTOCOL_PROOF':
        return None
    expected = dict(status=regions['status'], resource_id=regions['resource_id'],
                    access_site_ids=sorted(access['access_site_id'] for record in regions['records'] for access in record['accesses']))
    core = {key: value for key, value in proof.items() if key not in ('proof_id', 'ir_binding', 'binding_id')}
    if proof.get('ir_binding') != expected or proof.get('proof_id') != make_id('SEQCOUNT_INDUCTION', core) or proof.get('binding_id') != make_id('BOUND_SEQCOUNT_INDUCTION', proof['proof_id'], expected):
        return None
    expected_names = {'INITIAL_COMMITTED_STATE', 'BEGIN_SERIALIZED_TRANSACTION', 'WRITE_FIELD_0', 'WRITE_FIELD_1', 'WRITE_FIELD_2', 'COMMIT_COMPLETE_TRANSACTION', 'ACCEPTED_READ_NO_FULL_WRAP'}
    obligations = proof.get('obligations', [])
    if proof.get('sequence_width') != 32 or proof.get('payload_fields') != 3 or len(obligations) != len(expected_names) or {item.get('name') for item in obligations} != expected_names or any(item.get('result') != 'UNSAT' for item in obligations):
        return None
    if proof.get('no_wrap_bound', {}).get('established_for_kernel') is not False:
        return None
    return proof


def irq_continuity(candidate, selected):
    """在列出的同帧 HARDIRQ 合同下，CPU 连续性不依赖字段语义模型回答。"""
    if candidate.get('cpu_selector') != 'CURRENT_AT_ACQUIRE' or not candidate.get('acquire_id') or not selected or any(event.get('execution_context') != 'HARDIRQ' or
                           event.get('acquire_function') != event.get('function') or
                           event.get('entry_execution_phase') or not event.get('entry_evidence')
                           for event in selected):
        return None
    return dict(question='Q1_CPU_CONTINUITY_ON_LISTED_ENTRY_ROUTES', result='PROVEN_FOR_LISTED_HARDIRQ_CONTRACTS',
                acquire_id=candidate.get('acquire_id'), access_site_id=candidate['access_site_id'],
                access_event_ids=sorted(event['access_event_id'] for event in selected),
                entry_ids=sorted({event['entry_id'] for event in selected}),
                assumptions=['DECLARED_HARDIRQ_ENTRY_CONTRACTS_ARE_VALID_THROUGH_THIS_ACCESS'],
                scope='LISTED_ROUTES_ONLY_NOT_ALL_CALLER_COVERAGE', global_safety_proven=False)


def resolve_protocol_rows(rows, bound, audit):
    """把真实 seqcount 角色和成功快照证明逐项关联，不制造模型回答或实际 CPU 相等事实。"""
    regions = audit.get('ir_regions', {})
    split = audit.get('instance_case_split', {})
    if regions.get('status') != 'BOUND_ACTUAL_IR_REGIONS' or split.get('result') != 'UNSAT':
        return []
    by_id = {event['access_event_id']: event for event in bound}
    roles = {}
    extension = bound_multi_transaction_proof(audit)
    for record in regions['records']:
        for access in record['accesses']:
            roles[access['access_site_id']] = access['role']
    records = []
    for row in rows:
        pair = row['static']
        task = by_id.get(pair.get('task_event_id'), {})
        irq = by_id.get(pair.get('irq_event_id'), {})
        if task.get('execution_context') != 'TASK' or irq.get('execution_context') != 'HARDIRQ':
            continue
        if task.get('resource_id') != regions['resource_id'] or irq.get('resource_id') != regions['resource_id']:
            continue
        reader = roles.get(task.get('access_site_id'))
        writer = roles.get(irq.get('access_site_id'))
        if reader not in ('BEGIN_READ', 'RETRY_READ', 'PAYLOAD_READ') or writer not in ('BEGIN_WRITE', 'END_WRITE', 'PAYLOAD_WRITE'):
            continue
        payload = reader == 'PAYLOAD_READ' and writer == 'PAYLOAD_WRITE'
        control = reader in ('BEGIN_READ', 'RETRY_READ') and writer in ('BEGIN_WRITE', 'END_WRITE')
        if not (payload or control):
            continue
        resolution = dict(question='Q3_ACCEPTED_SNAPSHOT_COHERENCE' if payload else 'Q3_SEQUENCE_CONFLICT_ROLE',
                          result='CONDITIONAL_UNSAT' if payload else 'RETRY_PROTOCOL_CONTROL_ACCESS',
                          task_event_id=task['access_event_id'], irq_event_id=irq['access_event_id'],
                          task_site_id=task['access_site_id'], irq_site_id=irq['access_site_id'],
                          task_role=reader, irq_role=writer,
                          target_cpu_cases=split['cases'], actual_cpu_equality_proven=False,
                          assumptions=split['assumptions'], scope=split['scope'],
                          remaining_unknowns=['FULL_ENTRY_REACHABILITY', 'ALL_WRITERS_AND_SERIALIZATION',
                                              'MULTIPLE_TRANSACTIONS_AND_SEQUENCE_WRAP', 'OTHER_PROGRAM_INVARIANTS',
                                              'ENTRY_OBJECT_AND_INITIAL_STATE_BINDING', 'INITIALIZATION_PUBLICATION_ORDER',
                                              'DYNAMIC_ALLOCATION_GENERATION_AND_CPU_INSTANCE_BINDING'],
                          global_safety_proven=False)
        resolution['resolution_id'] = make_id('CONDITIONAL_PROTOCOL_RESOLUTION', resolution)
        # 局部补证不能删除其他分析阶段留下的义务或已关联证据。
        prior_unknowns = row['validation'].get('remaining_unknowns', [])
        prior_resolutions = row.get('resolved_subobligations', [])
        row['resolved_subobligations'] = list(prior_resolutions) + [resolution]
        if payload and extension:
            added = dict(question='Q3_SERIALIZED_MULTI_TRANSACTION_COHERENCE', result='CONDITIONAL_INDUCTIVE_UNSAT',
                proof_id=extension['proof_id'], binding_id=extension['binding_id'],
                scope=extension['scope'], assumptions=extension['assumptions'],
                no_wrap_bound=extension['no_wrap_bound'], remaining_unknowns=extension['remaining_unknowns'],
                global_safety_proven=False)
            row['resolved_subobligations'].append(added)
            resolution['remaining_unknowns'] = ['FULL_ENTRY_REACHABILITY', 'ALL_WRITERS_AND_SERIALIZATION',
                                               'SEQUENCE_WRAP_BOUND_NOT_ESTABLISHED', 'OTHER_PROGRAM_INVARIANTS',
                                               'ENTRY_OBJECT_AND_INITIAL_STATE_BINDING', 'INITIALIZATION_PUBLICATION_ORDER',
                                               'DYNAMIC_ALLOCATION_GENERATION_AND_CPU_INSTANCE_BINDING']
            resolution['multi_transaction_binding_id'] = extension['binding_id']
            # ID 必须包含新增范围和边界；旧批结果保留其原有身份。
            resolution['resolution_id'] = make_id('CONDITIONAL_PROTOCOL_RESOLUTION', {key: value for key, value in resolution.items() if key != 'resolution_id'})
        partition = audit.get('observed_write_partition', {})
        expected_sites = sorted(access['access_site_id'] for record in regions['records'] for access in record['accesses'] if access['operation'] == 'write')
        partition_core = {key: value for key, value in partition.items() if key != 'partition_id'}
        if partition.get('status') == 'OBSERVED_MODULE_WRITES_PARTITIONED' and partition.get('resource_id') == regions['resource_id'] and partition.get('protocol_write_sites') == expected_sites and partition.get('partition_id') == make_id('OBSERVED_SEQCOUNT_WRITES', partition_core):
            row['resolved_subobligations'].append(dict(question='Q3_OBSERVED_WRITER_FIELD_PARTITION',
                result='OBSERVED_WRITES_ACCOUNTED_FOR', partition_id=partition['partition_id'],
                scope=partition['scope'], remaining_unknowns=partition['remaining_unknowns'], global_safety_proven=False))
        if row['validation'].get('reason') == 'OFFLINE_RESPONSE_REQUIRED':
            row['validation']['reason'] = 'SEQCOUNT_SUBOBLIGATIONS_RESOLVED_REMAINING_GLOBAL_EVIDENCE'
            row['validation']['remaining_unknowns'] = list(dict.fromkeys(prior_unknowns + resolution['remaining_unknowns']))
            row['validation']['semantic_evidence_origin'] = 'REVIEWED_SOURCE_AND_EMITTED_IR_PROTOCOL_NOT_MODEL_RESPONSE'
        records.append(dict(candidate_id=row['candidate_id'], **resolution))
    return records
