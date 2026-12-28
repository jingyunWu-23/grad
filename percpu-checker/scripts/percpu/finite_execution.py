"""按真实有界 CFG 联合执行直接调用，来源、槽位快照、同步与代次不跨路径汇合。"""
from collections import defaultdict
from copy import deepcopy

from percpu.identity import make_id
from percpu.predicates import PredicateError
from percpu.scalar_values import compile_value
from percpu.smt import solve


class UnsupportedExecution(ValueError):
    """未支持的语义必须停止该执行，不能把未知副作用当作保持状态。"""
    pass


class FiniteExecutions:
    """任务内重建有限调用实例，SAT 仅是显式初始假设下的结构见证。"""
    def __init__(self, events, run, path_budget=16, step_budget=2048, depth_budget=8):
        """按运行身份收集函数体，拒绝缺失或歧义调用定义。"""
        if min(path_budget, step_budget, depth_budget) <= 0:
            raise ValueError('finite execution budgets must be positive')
        self.run = run
        self.bodies = {}
        self.definitions = defaultdict(list)
        self.path_budget, self.step_budget, self.depth_budget = path_budget, step_budget, depth_budget
        for event in events:
            if event.get('analysis_run_id') != run['analysis_run_id']:
                raise ValueError('finite execution run mismatch')
            if event['kind'] == 'function':
                key = event['function_id'], event['module_id']
                if key in self.bodies:
                    raise ValueError('duplicate finite execution function body')
                self.bodies[key] = event
                self.definitions[key[0]].append(key)
        self.remaining = 0
        self.control_resources = {event.get('resource_id') for event in events if event.get('symbol') in
                                  ('__preempt_count', 'this_cpu_off', 'current_task')}
        self.control_resources.update(reference['value_id'] for event in events if event['kind'] == 'function'
                                      for reference in event.get('pointer_flow', {}).get('values', [])
                                      if reference.get('symbol') in ('__preempt_count', 'this_cpu_off', 'current_task'))

    def initial(self):
        """初始标量值作为有限条件模型输入，不能认证为目标内核真实初值。"""
        return dict(frames={}, slots={}, slot_origins={}, scalars={}, arrays={}, declarations={}, reads={}, symbols={},
                    events=[], calls=[], constraints=[], guard_constraints=[], freed={}, intervals=[], cpu='(_ bv0 32)',
                    preempt=0, migrate=0, bh=0, irq='UNKNOWN', migrations=0, complete=True,
                    assumptions=['DECLARED_ENTRY_DEPTHS_ZERO', 'ENTRY_CPU_ZERO_OR_NORMALIZED_CURRENT_INSTANCE', 'SYMBOLIC_INITIAL_SCALAR_STATE',
                                 'NON_NULL_PERCPU_ALLOCATIONS', 'CONSERVATIVE_TWO_CPU_PREEMPTION_AT_UNPROTECTED_BOUNDARIES',
                                 'TRUSTED_EXTERNAL_KERNEL_API_CONTRACTS'])

    def pointer(self, reference, state, frame, interface, active=None):
        """按调用帧求指针；无法解释的转换、SELECT 或来源不猜测唯一地址。"""
        if reference is None:
            return None
        active = set() if active is None else active
        identifier = reference['value_id']
        if identifier in active:
            return None
        active.add(identifier)
        kind = reference['value_kind']
        if kind in ('RESOURCE', 'GLOBAL'):
            return dict(kind=kind, root=identifier, offset=0)
        if kind == 'CONSTANT_EXPRESSION' and reference.get('operand_ir') == 'null':
            return dict(kind='NULL', root='null', offset=0)
        values = state['frames'][frame]
        if identifier in values:
            return deepcopy(values[identifier])
        if reference.get('opcode') == 'alloca':
            return dict(kind='STACK', root=make_id('STACK_INSTANCE', frame, identifier), offset=0)
        incoming = [item for item in interface['transfers'] if item['target']['value_id'] == identifier
                    and item['relation'] not in ('PRIVATE_SLOT_REACHING_VALUE', 'PHI_ALTERNATIVE', 'CPU_POINTER_ACQUISITION')]
        targets = []
        for transfer in incoming:
            if transfer.get('offset_status') != 'KNOWN':
                return None
            value = self.pointer(transfer['source'], state, frame, interface, set(active))
            if value is None:
                return None
            value['offset'] += transfer['byte_offset']
            targets.append(value)
        if targets and all(value == targets[0] for value in targets):
            return targets[0]
        return None

    def scalar(self, expression, state, frame):
        """同一帧的读取保持实际快照，实参表达式在调用处绑定。"""
        if expression is None:
            raise UnsupportedExecution('SCALAR_EXPRESSION_UNSUPPORTED')
        try:
            return compile_value(expression, expression['width'], frame, state['symbols'], read_values=state['reads'])
        except (PredicateError, KeyError) as error:
            raise UnsupportedExecution('SCALAR_EXPRESSION_UNBOUND: ' + str(error)) from error

    def interval(self, pointer, width, state):
        """固定区间之外或部分重叠的别名不使用互不相交内存假设。"""
        if (pointer is None or pointer['kind'] == 'NULL' or not isinstance(width, int) or width <= 0 or
                not -(1 << 63) <= pointer['offset'] < (1 << 63)):
            raise UnsupportedExecution('MEMORY_ADDRESS_OR_WIDTH_UNRESOLVED')
        location = pointer['kind'], pointer['root'], pointer['offset'], width
        for old in state['intervals']:
            if old[:2] == location[:2] and old != location and max(old[2], location[2]) < min(old[2] + old[3], location[2] + location[3]):
                raise UnsupportedExecution('PARTIAL_OVERLAP_OR_TYPE_ALIAS_UNSUPPORTED')
        if location not in state['intervals']:
            state['intervals'].append(location)
        return location

    def memory(self, access, step, state, frame, interface, call_sites):
        """顺序指针写入强更新，读取保存值；Per-CPU 标量按 CPU 下标使用 SMT 数组。"""
        if access.get('atomic') or access['operation'] not in ('read', 'write'):
            raise UnsupportedExecution('ATOMIC_OR_RMW_EXECUTION_UNSUPPORTED')
        pointer = self.pointer(access['pointer'], state, frame, interface)
        location = self.interval(pointer, access.get('access_bytes'), state)
        if pointer['root'] in self.control_resources:
            raise UnsupportedExecution('CPU_CONTROL_MEMORY_ACCESS_REQUIRES_EXACT_MODEL')
        site = access['site']['access_site_id']
        event = dict(site=site, access_site_id=site, module_id=interface['module_id'], function_id=access['site']['function_id'], call_sites=list(call_sites),
                     operation=access['operation'], access_bytes=access['access_bytes'], pointer=deepcopy(pointer), irq_state=state['irq'],
                     preempt_depth=state['preempt'], migration_depth=state['migrate'], bh_depth=state['bh'],
                     cpu=state['cpu'], instance_site_id=make_id('JOINT_EVENT', frame, site))
        if pointer['root'] in state['freed']:
            event['use_after_free'] = deepcopy(state['freed'][pointer['root']])
        state['events'].append(event)
        result = step.get('result')
        pointer_value = bool(result) or access.get('stored_value', {}).get('value_kind') in ('RESOURCE', 'GLOBAL', 'ARGUMENT') or (
            access.get('stored_value', {}).get('opcode') in ('alloca', 'call', 'load', 'getelementptr', 'phi', 'select', 'bitcast'))
        if not access.get('scalar_width'):
            pointer_value = True
        if pointer_value and not access.get('scalar_width'):
            if pointer['kind'] not in ('GLOBAL', 'STACK'):
                raise UnsupportedExecution('PERCPU_POINTER_SLOT_INSTANCE_UNSUPPORTED')
            if access['operation'] == 'write':
                value = self.pointer(access.get('stored_value'), state, frame, interface)
                if value is None:
                    raise UnsupportedExecution('POINTER_STORE_VALUE_UNRESOLVED')
                state['slots'][location] = deepcopy(value)
                event['stored_pointer'] = deepcopy(value)
                state['slot_origins'][location] = deepcopy(event)
            else:
                if location not in state['slots']:
                    raise UnsupportedExecution('SHARED_SLOT_REACHING_WRITE_UNKNOWN')
                value = deepcopy(state['slots'][location])
                state['frames'][frame][result['value_id']] = value
                event['loaded_pointer'] = value
                event['reaching_write'] = deepcopy(state['slot_origins'][location])
            return
        width = access.get('scalar_width')
        if not width:
            raise UnsupportedExecution('MEMORY_SCALAR_TYPE_UNSUPPORTED')
        per_cpu = pointer['kind'] == 'RESOURCE' or 'cpu' in pointer
        if per_cpu:
            array_key = pointer['root'], pointer['offset'], width
            if array_key not in state['arrays']:
                name = 'memory_' + str(len(state['declarations']))
                state['declarations'][name] = f'(Array (_ BitVec 32) (_ BitVec {width}))'
                state['arrays'][array_key] = name
            cpu = pointer.get('cpu', state['cpu'])
            if access['operation'] == 'read':
                value = f'(select {state["arrays"][array_key]} {cpu})'
            else:
                value = self.scalar(access.get('stored_expression'), state, frame)
                name = 'memory_write_' + str(len(state['declarations']))
                state['declarations'][name] = f'(Array (_ BitVec 32) (_ BitVec {width}))'
                state['constraints'].append(f'(= {name} (store {state["arrays"][array_key]} {cpu} {value}))')
                state['arrays'][array_key] = name
        else:
            if access['operation'] == 'read':
                if location not in state['scalars']:
                    if pointer['kind'] == 'STACK':
                        raise UnsupportedExecution('UNINITIALIZED_STACK_SCALAR')
                    name = 'scalar_' + str(len(state['declarations']))
                    state['declarations'][name] = f'(_ BitVec {width})'
                    state['scalars'][location] = name
                value = state['scalars'][location]
            else:
                value = self.scalar(access.get('stored_expression'), state, frame)
                name = 'scalar_write_' + str(len(state['declarations']))
                state['declarations'][name] = f'(_ BitVec {width})'
                state['constraints'].append(f'(= {name} {value})')
                state['scalars'][location] = name
        event.update(value_expression=value, scalar_width=width)
        if access['operation'] == 'read':
            name = 'read_' + event['instance_site_id'].rsplit('_', 1)[-1]
            state['declarations'][name] = f'(_ BitVec {width})'
            state['constraints'].append(f'(= {name} {value})')
            state['reads'][frame, site] = name, width
            event.update(read_symbol=name, value_expression=name)
        if pointer.get('cpu_selector') == 'CURRENT_AT_ACQUIRE':
            event['migration_violation'] = f'(distinct {pointer["cpu"]} {state["cpu"]})'

    def execute(self, key, state, arguments=None, scalar_arguments=None, call_sites=(), stack=()):
        """完整枚举受支持无环路径，递归、未知调用和预算耗尽保留带原因的前缀。"""
        body = self.bodies[key]
        interface = body.get('pointer_flow', {})
        if key in stack or len(stack) >= self.depth_budget or not interface.get('execution_paths'):
            state['complete'] = False
            state['reason'] = ('JOINT_RECURSION_OR_DEPTH_UNSUPPORTED' if key in stack or len(stack) >= self.depth_budget else
                               'JOINT_CFG_' + interface.get('execution_path_status', 'INTERFACE_UNAVAILABLE'))
            return [(state, None)]
        results = []
        for path in interface['execution_paths']:
            if len(results) >= self.path_budget:
                state['complete'] = False
                state['reason'] = 'JOINT_PATH_BUDGET'
                results.append((state, None))
                break
            current = deepcopy(state)
            frame = make_id('JOINT_FRAME', key, call_sites)
            current['frames'][frame] = {parameter['value_id']: deepcopy((arguments or {}).get(parameter['argument_index']))
                                        for parameter in interface['parameters']}
            for index, value in (scalar_arguments or {}).items():
                current['symbols'][frame, index] = value
            active = [(current, None)]
            accesses = {item['site']['access_site_id']: item for item in interface['accesses']}
            calls = {item['site']['access_site_id']: item for item in interface['calls']}
            returned = {item['site']['access_site_id']: item['value'] for item in interface['returns']}
            unknown = {item['site']['access_site_id'] for item in interface['gaps']
                       if item['reason'] == 'CALL_TARGET_OR_ASM_EFFECT_UNKNOWN'}
            for step in path['steps']:
                updated = []
                for item, result_pointer in active:
                    if not item['complete']:
                        updated.append((item, result_pointer))
                        continue
                    self.remaining -= 1
                    site = step['site']['access_site_id']
                    try:
                        if self.remaining < 0:
                            raise UnsupportedExecution('JOINT_STEP_BUDGET')
                        if not (item['preempt'] or item['migrate'] or item['bh'] or item['irq'] == 'DISABLED'):
                            name_cpu = 'cpu_' + str(item['migrations'])
                            item['migrations'] += 1
                            item['declarations'][name_cpu] = '(_ BitVec 32)'
                            item['constraints'].append(f'(bvule {name_cpu} (_ bv1 32))')
                            item['cpu'] = name_cpu
                        if step['opcode'] == 'fence':
                            raise UnsupportedExecution('FENCE_EXECUTION_UNSUPPORTED')
                        if site in unknown and not step.get('preserves_execution_state'):
                            raise UnsupportedExecution('UNKNOWN_CALL_OR_ASSEMBLY_EFFECT')
                        if step.get('phi_source'):
                            item['frames'][frame][step['result']['value_id']] = self.pointer(step['phi_source'], item, frame, interface)
                        if 'guard_required' in step:
                            value = self.scalar(step.get('guard'), item, frame)
                            condition = f'(= {value} (_ bv1 1))'
                            constraint = condition if step['guard_required'] else f'(not {condition})'
                            item['constraints'].append(constraint)
                            item['guard_constraints'].append(constraint)
                        if site in accesses:
                            self.memory(accesses[site], step, item, frame, interface, call_sites)
                        if site in calls:
                            branches = self.call(calls[site], key, item, frame, interface, call_sites, stack)
                            updated.extend(branches)
                            continue
                        if site in returned:
                            result_pointer = self.pointer(returned[site], item, frame, interface)
                        updated.append((item, result_pointer))
                    except UnsupportedExecution as error:
                        item.update(complete=False, reason=str(error))
                        updated.append((item, None))
                active = updated[:self.path_budget]
                if len(updated) > self.path_budget:
                    active[-1][0].update(complete=False, reason='JOINT_PATH_BUDGET')
            results.extend(active)
        return results

    def call(self, call, key, state, frame, interface, call_sites, stack):
        """调用入口和返回出口携带同一状态，解除保护会影响后续调用者访问。"""
        name = call['callee']
        site = call['site']['access_site_id']
        arguments = {arg['index']: self.pointer(arg['value'], state, frame, interface) for arg in call['arguments']}
        scalars = {arg['index']: (self.scalar(arg['expression'], state, frame), arg['expression']['width'])
                   for arg in call.get('scalar_arguments', [])}
        changes = {'preempt_disable': ('preempt', 1), 'preempt_enable': ('preempt', -1),
                   'migrate_disable': ('migrate', 1), 'migrate_enable': ('migrate', -1),
                   'local_bh_disable': ('bh', 1), 'local_bh_enable': ('bh', -1)}
        builtin = call.get('kernel_api_identity') and not call['callee_defined'] and not self.definitions[call['callee_id']]
        if builtin and name in changes:
            dimension, delta = changes[name]
            state[dimension] += delta
            if state[dimension] < 0:
                raise UnsupportedExecution('SYNC_DEPTH_UNDERFLOW_FOR_DECLARED_ENTRY')
            state['events'].append(dict(operation='sync', api=name, site=site, call_sites=list(call_sites),
                                        dimension=dimension, delta=delta, irq_state=state['irq']))
        elif builtin and name in ('local_irq_disable', 'local_irq_enable'):
            state['irq'] = 'DISABLED' if name == 'local_irq_disable' else 'ENABLED'
            state['events'].append(dict(operation='sync', api=name, site=site, call_sites=list(call_sites), irq_state=state['irq']))
        elif builtin and name in ('schedule', 'cond_resched'):
            if not (state['preempt'] or state['migrate'] or state['bh'] or state['irq'] == 'DISABLED'):
                name_cpu = 'cpu_' + str(state['migrations'])
                state['migrations'] += 1
                state['declarations'][name_cpu] = '(_ BitVec 32)'
                state['constraints'].append(f'(bvule {name_cpu} (_ bv1 32))')
                state['cpu'] = name_cpu
            state['events'].append(dict(operation='schedule', site=site, call_sites=list(call_sites), cpu=state['cpu']))
        elif builtin and call['acquisition_api']:
            value = deepcopy(arguments.get(0))
            if value is None:
                raise UnsupportedExecution('CPU_POINTER_ORIGIN_UNRESOLVED')
            if 'cpu' in value:
                raise UnsupportedExecution('DOUBLE_CPU_MATERIALIZATION')
            if name == 'per_cpu_ptr':
                if 1 not in scalars or scalars[1][1] != 32:
                    raise UnsupportedExecution('EXPLICIT_CPU_EXPRESSION_UNRESOLVED')
                value['cpu'] = scalars[1][0]
                value['cpu_selector'] = 'EXPLICIT'
            else:
                value['cpu'] = state['cpu']
                value['cpu_selector'] = 'CURRENT_AT_ACQUIRE'
            if name == 'get_cpu_ptr':
                state['preempt'] += 1
                state['events'].append(dict(operation='sync', api=name, site=site, call_sites=list(call_sites),
                                            dimension='preempt', delta=1, irq_state=state['irq']))
            value['acquire_site_id'] = site
            value['acquire_instance_id'] = make_id('JOINT_ACQUIRE', frame, site)
            state['frames'][frame][call['result']['value_id']] = value
        elif builtin and call['percpu_allocation']:
            value = dict(kind='ALLOCATION', root=make_id('JOINT_ALLOCATION_GENERATION', frame, site), offset=0,
                         allocation_id=make_id('ALLOCATION_SITE', site))
            state['frames'][frame][call['result']['value_id']] = value
        elif builtin and call.get('percpu_free'):
            value = arguments.get(0)
            if value is None or value['kind'] != 'ALLOCATION' or value['offset'] != 0 or 'cpu' in value:
                raise UnsupportedExecution('FREE_BASE_OR_ALLOCATION_GENERATION_UNRESOLVED')
            state['freed'][value['root']] = dict(site=site, instance_site_id=make_id('JOINT_FREE', frame, site),
                                                allocation_id=value['allocation_id'])
            state['events'].append(dict(operation='free', site=site, pointer=value, call_sites=list(call_sites)))
        elif name.startswith('llvm.dbg.') or name.startswith('llvm.lifetime.'):
            pass
        else:
            definitions = self.definitions[call['callee_id']]
            local = call['callee_id'], key[1]
            target = local if call['callee_defined'] and local in definitions else definitions[0] if len(definitions) == 1 else None
            if target is None:
                raise UnsupportedExecution('JOINT_CALLEE_BODY_MISSING_OR_AMBIGUOUS')
            entry = {dimension: state[dimension] for dimension in ('preempt', 'migrate', 'bh', 'irq')}
            branches = self.execute(target, state, arguments, scalars, call_sites + (site,), stack + (key,))
            for branch, returned in branches:
                branch['calls'].append(dict(site=site, callee_id=target[0], module_id=target[1], call_sites=list(call_sites),
                                            argument_bindings=arguments, entry_sync=entry, exit_sync={dimension: branch[dimension] for dimension in entry},
                                            complete=branch['complete']))
                if call.get('result'):
                    branch['frames'][frame][call['result']['value_id']] = deepcopy(returned)
            return [(branch, None) for branch, _ in branches]
        return [(state, None)]

    def build(self, preferred=(), root_budget=256, sequences=()):
        """输出逐根函数的独立执行与同步调用记录，未知路径保留而非排除。"""
        if root_budget <= 0:
            raise ValueError('finite execution root budget must be positive')
        roots = []
        keys = sorted(self.bodies, key=lambda key: (key[0] not in preferred, key))
        for key in keys[:root_budget]:
            self.remaining = self.step_budget
            paths = []
            for alternative, (state, _) in enumerate(self.execute(key, self.initial())):
                for _, (name, width) in state['symbols'].items():
                    if name.startswith('input_'):
                        state['declarations'][name] = f'(_ BitVec {width})'
                value = dict(complete=state['complete'], reason=state.get('reason'), events=state['events'],
                             calls=state['calls'], constraints=state['constraints'], guard_constraints=state['guard_constraints'],
                             declarations=state['declarations'],
                             assumptions=state['assumptions'], verdict='Unknown')
                value['alternative_index'] = alternative
                value['path_id'] = make_id('JOINT_EXECUTION_PATH', key, value)
                paths.append(value)
            roots.append(dict(function_id=key[0], module_id=key[1], function=self.bodies[key]['function'], paths=paths))
        if len({sequence['scenario_id'] for sequence in sequences}) != len(sequences):
            raise ValueError('duplicate joint entry sequence id')
        if len(sequences) > 16:
            raise ValueError('joint entry sequence budget exceeded')
        for sequence in sequences:
            functions = sequence['functions']
            if not functions or len(functions) > self.depth_budget:
                raise ValueError('joint entry sequence length unsupported')
            states = [self.initial()]
            self.remaining = self.step_budget
            for ordinal, function in enumerate(functions):
                key = function['function_id'], function['module_id']
                if key not in self.bodies:
                    raise ValueError('joint entry sequence function missing')
                following = []
                for state in states:
                    if not state['complete']:
                        following.append(state)
                        continue
                    entry = make_id('DECLARED_ENTRY_OCCURRENCE', sequence['scenario_id'], ordinal)
                    following.extend(value for value, _ in self.execute(key, state, call_sites=(entry,)))
                states = following[:self.path_budget]
                if len(following) > self.path_budget:
                    states[-1].update(complete=False, reason='JOINT_ENTRY_SEQUENCE_PATH_BUDGET')
            paths = []
            for alternative, state in enumerate(states):
                for _, (name, width) in state['symbols'].items():
                    if name.startswith('input_'):
                        state['declarations'][name] = f'(_ BitVec {width})'
                value = dict(complete=state['complete'], reason=state.get('reason'), events=state['events'],
                             calls=state['calls'], constraints=state['constraints'], guard_constraints=state['guard_constraints'],
                             declarations=state['declarations'], assumptions=state['assumptions'] +
                             ['DECLARED_ORDERED_ENTRY_SEQUENCE_NOT_RUNTIME_REACHABILITY_PROOF'], verdict='Unknown')
                value['alternative_index'] = alternative
                value['path_id'] = make_id('JOINT_ENTRY_SEQUENCE_PATH', sequence, value)
                paths.append(value)
            roots.append(dict(function_id=make_id('JOINT_ENTRY_SEQUENCE', sequence), module_id='DECLARED_ENTRY_SEQUENCE',
                              function=sequence['scenario_id'], sequence_function_ids=[item['function_id'] for item in functions], paths=paths))
        gaps = [dict(reason=path['reason'], function_id=root['function_id'], module_id=root['module_id'],
                     path_id=path['path_id']) for root in roots for path in root['paths'] if not path['complete']]
        pending = [dict(function_id=key[0], module_id=key[1]) for key in keys[root_budget:]]
        if pending:
            gaps.append(dict(reason='JOINT_ROOT_BUDGET', pending_roots=pending))
        return dict(schema_version=1, analysis_run_id=self.run['analysis_run_id'], model='FINITE_JOINT_EXECUTION_V1',
                    roots=roots, pending_roots=pending, gaps=gaps, budgets=dict(paths=self.path_budget, steps=self.step_budget, depth=self.depth_budget),
                    proof_scope='CONDITIONAL_ACYCLIC_EXECUTIONS_NOT_GLOBAL_COVERAGE')


def validate_joint_candidate(row, rule, executions, solver):
    """新摘要义务使用真正的同路径实例和 SMT；有限 UNSAT 不关闭原候选。"""
    proof = row['propagation_evidence']
    records = []
    for root in executions['roots']:
        if (rule == 'RQ1' and root['function_id'] != proof['summary_function_id'] and
                proof['summary_function_id'] not in root.get('sequence_function_ids', [])):
            continue
        for path in root['paths']:
            if not path['complete']:
                continue
            violations = []
            relevant = False
            sites = {event['site'] for event in path['events']}
            for event in path['events']:
                if rule == 'RQ1' and event.get('site') == proof['use_site_id']:
                    pointer = event.get('pointer', {})
                    if (pointer.get('root') == proof['resource_id'] and pointer.get('acquire_site_id') == proof['acquire_site_id'] and
                            event.get('migration_violation')):
                        relevant = True
                        violations.append(event['migration_violation'])
                if (rule == 'RQ2' and event.get('site') == proof['use_site_id'] and proof['free_site_id'] in sites and
                        event.get('pointer', {}).get('allocation_id') in proof['possible_allocation_ids']):
                    relevant = True
                if rule == 'RQ2' and event.get('site') == proof['use_site_id'] and event.get('use_after_free'):
                    free = event['use_after_free']
                    if free['site'] == proof['free_site_id'] and free['allocation_id'] in proof['possible_allocation_ids']:
                        violations.append('true')
            if not relevant:
                continue
            smt = '(set-logic QF_AUFBV)\n' + '\n'.join(f'(declare-fun {name} () {sort})' for name, sort in path['declarations'].items())
            smt += '\n' + '\n'.join(f'(assert {value})' for value in path['constraints'])
            smt += '\n(assert (or ' + ' '.join(violations or ['false']) + '))\n(check-sat)\n(get-model)\n'
            result = solve(smt, solver)
            records.append(dict(path_id=path['path_id'], root_function_id=root['function_id'],
                                result=result, smtlib=smt, assumptions=path['assumptions']))
    if not records:
        return row['validation']
    result = 'SAT' if any(item['result']['result'] == 'SAT' for item in records) else 'UNSAT' if all(
        item['result']['result'] == 'UNSAT' for item in records) else 'Unknown'
    return dict(result=result, verdict='Unknown', retain_candidate=True,
                reason='CONDITIONAL_JOINT_PATH_REQUIRES_ENTRY_INSTANCE_AND_SEMANTIC_REVIEW',
                joint_execution_records=records, global_safety_proven=False)


def attach_sync_transfers(summaries, executions):
    """把同路径调用的相对同步转移绑定到摘要版本，不把调用参数条件删除。"""
    if summaries['analysis_run_id'] != executions['analysis_run_id']:
        raise ValueError('sync transfer analysis run mismatch')
    transfers = defaultdict(list)
    for root in executions['roots']:
        for path in root['paths']:
            if not path['complete']:
                continue
            for call in path['calls']:
                deltas = dict(preempt=0, migrate=0, bh=0)
                required = dict(deltas)
                prefix = call['call_sites'] + [call['site']]
                irq_updates = []
                for event in path['events']:
                    if event['call_sites'][:len(prefix)] != prefix or event['operation'] != 'sync':
                        continue
                    dimension = event.get('dimension')
                    if dimension:
                        deltas[dimension] += event['delta']
                        required[dimension] = max(required[dimension], -deltas[dimension])
                    if event.get('api') in ('local_irq_disable', 'local_irq_enable'):
                        irq_updates.append(event['irq_state'])
                transfer = dict(joint_path_id=path['path_id'], call_site_id=call['site'], call_sites=call['call_sites'],
                                entry_requirements=required, depth_delta=deltas,
                                irq_transfer=irq_updates[-1] if irq_updates else 'PRESERVE',
                                argument_bindings=call['argument_bindings'],
                                entry_sync=call['entry_sync'], exit_sync=call['exit_sync'],
                                assumptions=path['assumptions'], scope='CONDITIONAL_FINITE_CALL_TRANSFER')
                transfers[call['callee_id'], call['module_id']].append(transfer)
    versions = {}
    for summary in summaries['summaries']:
        key = summary['function_id'], summary['module_id']
        records = sorted(transfers[key], key=lambda value: make_id('SYNC_TRANSFER', value))
        summary['base_summary_version'] = summary['summary_version']
        summary['sync_transfers'] = records
        summary['sync_transfer_status'] = 'CONDITIONAL_TRANSFERS_RECORDED' if records else 'NOT_OBSERVED'
        summary['sync_transfer_scope'] = 'OBSERVED_COMPLETE_JOINT_CALL_PATHS_NOT_UNIVERSAL_CONTRACT'
        summary['summary_version'] = make_id('SUMMARY_WITH_SYNC_TRANSFERS', summary['summary_version'], records)
        versions[key] = summary['summary_version']
    for summary in summaries['summaries']:
        for dependency in summary['dependencies']:
            dependency['summary_version'] = versions.get((dependency['function_id'], dependency['module_id']))
    return summaries
