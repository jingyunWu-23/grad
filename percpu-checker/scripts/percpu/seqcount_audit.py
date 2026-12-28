"""源绑定 seqcount 成功读取审计；有界协议证书不替代实例、所有写者和内存模型证明。"""
import hashlib
import itertools
import json
from pathlib import Path

from percpu.replay import digest_file
from percpu.smt import solve
from percpu.seqcount_induction import prove_serialized_snapshots
from percpu.identity import make_id
from percpu.seqcount_partition import partition_observed_writes


def snapshot_formula(writer_fields=('last_update', 'acnt', 'mcnt'), check_retry=True, sequence_width=32,
                     symbolic_instances=False):
    """枚举一次写事务与一次读尝试的全部保序交错，查询成功读取是否混合新旧版本。"""
    if not 2 <= sequence_width <= 64 or not 1 <= len(writer_fields) <= 4 or len(set(writer_fields)) != len(writer_fields):
        raise ValueError('SEQCOUNT_PROOF_BUDGET_OR_WIDTH')
    size = len(writer_fields)
    declarations = f'(declare-const seq (_ BitVec {sequence_width}))\n'
    if symbolic_instances:
        declarations += '(declare-const reader_cpu (_ BitVec 32))\n(declare-const writer_cpu (_ BitVec 32))\n'
    for index in range(size):
        declarations += f'(declare-const old_{index} (_ BitVec 64))\n(declare-const new_{index} (_ BitVec 64))\n'
    clauses = []
    # 写者的 begin/payload/end 与读者的 begin/payload/retry 分别保持源码顺序。
    for writer_positions in itertools.combinations(range(2 * (size + 2)), size + 2):
        positions = set(writer_positions)
        memory = [f'old_{index}' for index in range(size)]
        sequence = 'seq'
        observed = []
        reader = 0
        writer = 0
        begin = None
        end = None
        for position in range(2 * (size + 2)):
            if position in positions:
                if writer in (0, size + 1):
                    increment = f'(bvadd {sequence} (_ bv1 {sequence_width}))'
                    sequence = f'(ite (= reader_cpu writer_cpu) {increment} {sequence})' if symbolic_instances else increment
                else:
                    memory[writer - 1] = (f'(ite (= reader_cpu writer_cpu) new_{writer - 1} old_{writer - 1})'
                                          if symbolic_instances else f'new_{writer - 1}')
                writer += 1
            else:
                if reader == 0:
                    begin = sequence
                elif reader == size + 1:
                    end = sequence
                else:
                    observed.append(memory[reader - 1])
                reader += 1
        even = f'(= (bvand {begin} (_ bv1 {sequence_width})) (_ bv0 {sequence_width}))'
        stable = f'(= {begin} {end})' if check_retry else 'true'
        old = '(and ' + ' '.join(f'(= {value} old_{index})' for index, value in enumerate(observed)) + ')'
        new = '(and ' + ' '.join(f'(= {value} new_{index})' for index, value in enumerate(observed)) + ')'
        clauses.append(f'(and {even} {stable} (not (or {old} {new})))')
    # 初态是任意偶数序列，不把启动零值伪装成任意运行时刻的当前初值。
    declarations += f'(assert (= (bvand seq (_ bv1 {sequence_width})) (_ bv0 {sequence_width})))\n'
    return declarations + '(assert (or ' + ' '.join(clauses) + '))\n', len(clauses)


def bind_regions(indexed, functions):
    """将真实 IR 关键区间绑定到同资源和同一 SSA 基址的实际访问，不补造完整调用路径。"""
    by_site = {}
    for event in indexed:
        if event['kind'] == 'access':
            key = event['function_id'], event['module_id'], event['access_site_id']
            by_site.setdefault(key, []).append(event)
    records = []
    for function in functions.values():
        regions = function.get('pointer_flow', {}).get('protocol_regions', [])
        expected = 'READER' if function['function'] == 'arch_freq_get_on_cpu' else 'WRITER'
        matches = [region for region in regions if region['kind'] == expected]
        if len(matches) != 1:
            return dict(status='UNKNOWN', reason='SEQCOUNT_UNIQUE_IR_REGION_REQUIRED', function=function['function'])
        region = matches[0]
        memory = []
        for step in region['steps']:
            if step['role'] in ('BARRIER', 'SUCCESS_GUARD'):
                continue
            key = function['function_id'], function['module_id'], step['site']['access_site_id']
            events = by_site.get(key, [])
            targets = {(event['resource_id'], event.get('byte_offset'), event.get('access_bytes'),
                        event.get('cpu_selector'), event['operation']) for event in events}
            offset = step.get('offset', 0)
            operation = 'write' if step['role'].endswith('WRITE') else 'read'
            selector = 'EXPLICIT' if expected == 'READER' else 'CURRENT_AT_ACQUIRE'
            if len(targets) != 1 or not events:
                return dict(status='UNKNOWN', reason='SEQCOUNT_IR_ACCESS_BINDING_AMBIGUOUS', access_site_id=key[2])
            resource, actual_offset, width, cpu, actual_operation = next(iter(targets))
            if actual_offset != offset or width != (8 if offset else 4) or cpu != selector or actual_operation != operation:
                return dict(status='UNKNOWN', reason='SEQCOUNT_IR_ACCESS_BINDING_MISMATCH', access_site_id=key[2])
            memory.append(dict(role=step['role'], access_site_id=key[2], byte_offset=offset,
                               resource_id=resource, cpu_selector=cpu, operation=operation, access_bytes=width))
        records.append(dict(function=function['function'], function_id=function['function_id'],
                            module_id=function['module_id'], region=region, accesses=memory))
    resources = {access['resource_id'] for record in records for access in record['accesses']}
    if len(resources) != 1:
        return dict(status='UNKNOWN', reason='SEQCOUNT_REGION_RESOURCE_MISMATCH')
    return dict(status='BOUND_ACTUAL_IR_REGIONS', resource_id=next(iter(resources)), records=records,
                semantics='SUCCESSFUL_READ_VERSION_COHERENCE_NOT_EQUAL_PAYLOAD_VALUES',
                pointer_stability='SAME_SSA_BASE_FOR_SEQUENCE_AND_ALL_PAYLOAD_FIELDS',
                execution_scope='REACHED_PROTOCOL_REGION_NOT_COMPLETE_ENTRY_REACHABILITY')


def accepted_attempt_boundary(regions):
    """给出成功读尝试的计数边界，实际内核写入次数仍需独立证明。"""
    writer = next(record for record in regions['records'] if record['region']['kind'] == 'WRITER')
    reader = next(record for record in regions['records'] if record['region']['kind'] == 'READER')
    increments = [access for access in writer['accesses'] if access['byte_offset'] == 0 and access['operation'] == 'write']
    retry = next(access for access in reader['accesses'] if access['role'] == 'RETRY_READ')
    width = retry['access_bytes'] * 8
    modulus = 2 ** width
    transactions = modulus // len(increments)
    return dict(scope='BOUND_SEQCOUNT_REGION_AND_SERIAL_COMPLETE_WRITER_CONTRACT',
        sequence_width=width, increments_per_complete_transaction=len(increments),
        min_positive_increments_for_equal_sequence=modulus,
        min_positive_complete_transactions_for_equal_sequence=transactions,
        max_complete_transactions_excluding_full_wrap=transactions - 1,
        writer_increment_sites=[access['access_site_id'] for access in increments],
        reader_retry_site=retry['access_site_id'],
        counter_initialization='STATIC_PER_CPU_SEQUENCE_AND_PAYLOAD_ZERO_BEFORE_RUNTIME_WRITES',
        writer_target='CPU_AT_THIS_CPU_PTR_CAPTURE',
        reader_target='EXPLICIT_CPU_ARGUMENT_INDEPENDENT_OF_EXECUTING_CPU',
        same_target_condition='reader argument equals CPU at writer capture for this static resource',
        same_target_proven=False,
        conditions=['same live sequence object and even start', 'ordered atomic counter observations',
                    'all counter writers use serialized complete begin/end transactions'],
        excluded_as_duration_bounds=['CONFIG_HZ', 'POST_RETRY_MAX_SAMPLE_AGE_CHECK'],
        runtime_transaction_upper_bound=None, established_for_kernel=False, verdict='Unknown')


def request_protocol_evidence(audit, selected, evidence_sha256):
    """向语义请求传递已绑定区间和实例分情况，不能把局部假设升级为全局事实。"""
    result = {key: audit[key] for key in ('scope', 'status', 'source_hashes', 'proof_result',
                                        'schedules', 'assumptions', 'remaining_unknowns')}
    regions = audit.get('ir_regions', {})
    split = audit.get('instance_case_split', {})
    if regions.get('status') != 'BOUND_ACTUAL_IR_REGIONS' or split.get('result') != 'UNSAT':
        return result
    roles = {access['access_site_id']: access['role'] for record in regions['records'] for access in record['accesses']}
    accesses = [dict(access_event_id=event['access_event_id'], access_site_id=event['access_site_id'],
                     function_id=event['function_id'], role=roles[event['access_site_id']])
                for event in selected if event['access_site_id'] in roles and event['resource_id'] == regions['resource_id']]
    if {access['access_site_id'] for access in accesses} != set(roles):
        return result
    result['native_static_evidence'] = dict(model='SEQCOUNT_BOUND_REGIONS_V1', evidence_sha256=evidence_sha256,
        ir_binding=regions['status'], semantics=regions['semantics'], pointer_stability=regions['pointer_stability'],
        execution_scope=regions['execution_scope'], region_accesses=accesses,
        instance_case_split={key: split[key] for key in ('result', 'schedules', 'scope', 'cases', 'assumptions', 'actual_cpu_equality_proven')})
    result['remaining_unknowns'] = ['full entry/caller reachability and all writers/serialization',
        'multiple writer transactions, full sequence wrap and other program invariants',
        'memory ordering beyond the declared finite ordered-access model',
        'actual CPU equality is not inferred; both target-instance cases are covered only within the stated query scope']
    return result


def audit_seqcount(indexed, source_root, config, solver, contract_path=None):
    """核对目标文件和 IR 调试校验和后输出有条件协议结果，整模块 verdict 始终 Unknown。"""
    result = dict(status='UNKNOWN', verdict='Unknown', retain_candidate=True,
                  scope='SOURCE_BOUND_ONE_WRITER_ONE_READ_ATTEMPT_SC', remaining_unknowns=[
                      'reader/writer CPU instance equality', 'all writers and serialization',
                      'unbounded retries, multiple writers and weak memory beyond reviewed seqcount contract'])
    if source_root is None:
        result['reason'] = 'SOURCE_ROOT_REQUIRED'
        return result
    contract_path = contract_path or Path(__file__).resolve().parents[2] / 'configs/seqcount_sample.json'
    contract = json.loads(Path(contract_path).read_text())
    functions = {event['function']: event for event in indexed if event['kind'] == 'function' and event.get('function') in (contract['reader'], contract['writer'])}
    if set(functions) != {contract['reader'], contract['writer']}:
        result['reason'] = 'REVIEWED_SEQCOUNT_FUNCTIONS_NOT_PRESENT'
        return result
    try:
        for relative, expected in contract['source_hashes'].items():
            path = Path(source_root) / relative
            if digest_file(path) != expected:
                raise ValueError('SEQCOUNT_REVIEWED_SOURCE_CHANGED')
        modules = {event['module_id']: event for event in indexed if event['kind'] == 'module'}
        headers = [event for event in indexed if event['kind'] == 'access' and
                   event.get('function') in functions and event.get('file', '').endswith('/seqlock.h')]
        if not headers:
            raise ValueError('SEQCOUNT_HEADER_IR_BINDING_MISSING')
        for event in headers:
            algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(event.get('source_checksum_kind'))
            path = Path(event.get('directory', '')) / event['file']
            if not algorithm or hashlib.new(algorithm, path.read_bytes()).hexdigest() != event.get('source_checksum'):
                raise ValueError('SEQCOUNT_HEADER_IR_CHECKSUM_MISMATCH')
        for function in functions.values():
            algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(function.get('source_checksum_kind'))
            path = Path(function.get('directory', '')) / function.get('file', '')
            if not algorithm or hashlib.new(algorithm, path.read_bytes()).hexdigest() != function.get('source_checksum'):
                raise ValueError('SEQCOUNT_IR_SOURCE_CHECKSUM_MISMATCH')
            if path.resolve() != (Path(source_root) / 'arch/x86/kernel/cpu/aperfmperf.c').resolve():
                raise ValueError('SEQCOUNT_WRONG_FUNCTION_SOURCE')
            if modules[function['module_id']]['config_hash'] != digest_file(config):
                raise ValueError('SEQCOUNT_CONFIG_CHANGED')
        configuration = Path(config).read_text().splitlines()
        if 'CONFIG_X86_64=y' not in configuration or 'CONFIG_SMP=y' not in configuration or 'CONFIG_PREEMPT_RT=y' in configuration:
            raise ValueError('SEQCOUNT_TARGET_CONFIG_UNSUPPORTED')
    except (OSError, KeyError, ValueError) as error:
        result['reason'] = str(error)
        return result
    formula, paths = snapshot_formula()
    solved = solve(formula, solver)
    result.update(status='CONDITIONAL_PROTOCOL_PROOF' if solved['result'] == 'UNSAT' else 'UNKNOWN',
                  resource_name=contract['resource'], reader_function_id=functions[contract['reader']]['function_id'],
                  writer_function_id=functions[contract['writer']]['function_id'], proof_result=solved['result'],
                  schedules=paths, smtlib=formula, source_hashes=contract['source_hashes'],
                  linear_trace_gaps={name: function.get('linear_trace', {}).get('reason') for name, function in functions.items()},
                  assumptions=['one serialized complete writer transaction; paired seq increments surround all payload writes',
                               'one read attempt accepted only when sequence is even and unchanged',
                               'sequentially consistent ordered accesses; no full sequence wrap within this finite attempt'],
                  interpretation='symbolic stable initial state and arbitrary old/new payloads; conditional protocol only')
    result['ir_regions'] = bind_regions(indexed, functions)
    if result['ir_regions']['status'] == 'BOUND_ACTUAL_IR_REGIONS':
        result['observed_write_partition'] = partition_observed_writes(indexed, result['ir_regions'])
        result['accepted_attempt_boundary'] = accepted_attempt_boundary(result['ir_regions'])
        instance_formula, count = snapshot_formula(symbolic_instances=True)
        instance_result = solve(instance_formula, solver)
        result['instance_case_split'] = dict(result=instance_result['result'], schedules=count, smtlib=instance_formula,
            scope='SAME_OR_DISTINCT_TARGET_CPU_FOR_ONE_WRITER_ONE_ACCEPTED_ATTEMPT_SC',
            actual_cpu_equality_proven=False, cases=['SAME_TARGET_PROTOCOL', 'DISTINCT_TARGET_NO_SHARED_WRITE'],
            assumptions=result['assumptions'], verdict='Unknown')
        extension = prove_serialized_snapshots(solver)
        extension['ir_binding'] = dict(status=result['ir_regions']['status'], resource_id=result['ir_regions']['resource_id'],
            access_site_ids=sorted(access['access_site_id'] for record in result['ir_regions']['records'] for access in record['accesses']))
        extension['binding_id'] = make_id('BOUND_SEQCOUNT_INDUCTION', extension['proof_id'], extension['ir_binding'])
        result['multi_transaction_proof'] = extension
    return result
