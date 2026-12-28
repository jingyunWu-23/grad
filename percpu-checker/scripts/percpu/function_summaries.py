"""按任务重建有限指针摘要，依赖变化触发重算，未知调用与截断不视为安全。"""
from collections import defaultdict, deque
import json

from percpu.identity import make_id


def origin_record(origin, evidence):
    """把有限来源格转换为可审计记录，未知偏移与已知偏移明确区分。"""
    kind, root, offset = origin
    return dict(kind=kind, root=root, offset_status='UNKNOWN' if offset is None else 'KNOWN',
                byte_offset=offset, evidence_sites=sorted(evidence))


def origin_key(record):
    """恢复摘要来源键，不把证据文本放入固定点状态。"""
    return record['kind'], record['root'], record['byte_offset']


def shifted(origin, offset):
    """偏移溢出或不支持的变换退化为未知，不能生成精确字段排除。"""
    kind, root, previous = origin
    total = None if previous is None or offset is None else previous + offset
    if total is not None and not -(1 << 63) <= total < (1 << 63):
        total = None
    return kind, root, total


class FunctionSummaries:
    """为已索引的唯一函数体建立有界来源闭包，固定点仅覆盖声明的抽象。"""
    def __init__(self, events, run, max_updates=10000, max_offsets=8, max_facts=4096,
                 local_rounds=64):
        """所有状态任务内新建；参数限制与残留队列一并进入输出。"""
        if min(max_updates, max_offsets, max_facts, local_rounds) <= 0:
            raise ValueError('summary budgets must be positive')
        self.run = run
        self.max_updates = max_updates
        self.max_offsets = max_offsets
        self.max_facts = max_facts
        self.local_rounds = local_rounds
        self.bodies = {}
        self.definitions = defaultdict(set)
        self.reads = defaultdict(list)
        self.writes = defaultdict(list)
        self.sync = defaultdict(set)
        for event in events:
            if event.get('analysis_run_id') != run['analysis_run_id']:
                raise ValueError('summary input analysis run mismatch')
            if event['kind'] == 'function':
                key = event['function_id'], event['module_id']
                self.bodies[key] = event
                self.definitions[key[0]].add(key)
            elif event['kind'] == 'resource_slot_read':
                self.reads[event['function_id'], event['module_id']].append(event)
            elif event['kind'] == 'resource_slot_write':
                self.writes[event['function_id'], event['module_id']].append(event)
            elif event['kind'] == 'sync_context':
                self.sync[event['function_id'], event['module_id']].add(event['sync_context_id'])
        self.dependencies = defaultdict(set)
        self.dependents = defaultdict(set)
        self.targets = {}
        self.missing = {}
        for key, body in sorted(self.bodies.items()):
            for call in body.get('pointer_flow', {}).get('calls', []):
                if call['acquisition_api'] or call['percpu_allocation'] or call.get('percpu_free'):
                    continue
                candidates = self.definitions[call['callee_id']]
                local = call['callee_id'], key[1]
                target = local if call['callee_defined'] and local in candidates else (
                    next(iter(candidates)) if len(candidates) == 1 else None)
                self.targets[key, call['site']['access_site_id']] = target
                if target is not None:
                    self.dependencies[key].add(target)
                    self.dependents[target].add(key)
                if target is None or 'pointer_flow' not in self.bodies[target]:
                    reason = 'CALLEE_BODY_AMBIGUOUS' if len(candidates) > 1 and target is None else (
                        'CALLEE_POINTER_INTERFACE_UNAVAILABLE' if target else 'CALLEE_BODY_MISSING')
                    item = dict(reason=reason, callee=call['callee'], callee_id=call['callee_id'],
                                function_id=key[0], module_id=key[1],
                                access_site_id=call['site']['access_site_id'])
                    self.missing[make_id('SUMMARY_MISSING', item)] = item
        self.summaries = {}
        self.recomputations = defaultdict(int)
        self.widened_bodies = set()

    def evaluate(self, key):
        """在当前被调摘要下求局部 SSA 闭包，递归偏移通过有限宽化收敛。"""
        body = self.bodies[key]
        interface = body.get('pointer_flow')
        if not interface or interface.get('model') != 'FINITE_POINTER_INTERFACE_V1':
            return dict(returns=[], effects=[], gaps=[dict(reason='FUNCTION_POINTER_INTERFACE_UNAVAILABLE')],
                        truncated=False, widened=False)
        state = defaultdict(dict)
        effects = defaultdict(dict)
        effect_meta = {}
        gaps = {make_id('SUMMARY_GAP', item): item for item in interface['gaps']}
        truncated = False
        widened = False
        facts = 0

        def add(table, target, origin, proof):
            """按来源根限制具体偏移数量，宽化后只保留未知偏移上界。"""
            nonlocal truncated, widened, facts
            values = table[target]
            kind, root, offset = origin
            siblings = [old for old in values if old[:2] == (kind, root)]
            unknown = kind, root, None
            if unknown in values:
                origin = unknown
            elif offset is None or len(siblings) >= self.max_offsets and origin not in values:
                origin = unknown
                evidence = set(proof)
                for old in siblings:
                    evidence.update(values.pop(old))
                    facts -= 1
                proof = evidence
                widened |= offset is not None
            if origin not in values:
                if facts >= self.max_facts:
                    truncated = True
                    return False
                values[origin] = set()
                facts += 1
                changed = True
            else:
                changed = False
            previous = len(values[origin])
            values[origin].update(proof)
            return changed or previous != len(values[origin])

        def source(reference):
            """常量与形参的来源只取索引提供的身份，不按变量名称猜测。"""
            return list(state[reference['value_id']].items())

        def substitute(record, arguments, call_site):
            """按调用点替换形参来源，绝不合并两个调用的实际实参。"""
            origin = origin_key(record)
            proof = set(record['evidence_sites']) | {call_site}
            if origin[0] != 'ARGUMENT':
                return [(origin, proof)]
            actual = arguments.get(origin[1])
            if actual is None:
                return [(('UNKNOWN', call_site, None), proof)]
            return [(shifted(value, origin[2]), evidence | proof) for value, evidence in source(actual)]

        for reference in interface['values']:
            kind = reference['value_kind']
            origin = None
            if kind == 'RESOURCE':
                origin = 'RESOURCE', reference['value_id'], 0
            elif kind == 'ARGUMENT':
                origin = 'ARGUMENT', reference['argument_index'], 0
            elif kind == 'GLOBAL':
                origin = 'OTHER', reference['value_id'], 0
            elif kind == 'INSTRUCTION' and reference.get('opcode') == 'alloca':
                origin = 'LOCAL', reference['value_id'], 0
            elif kind == 'CONSTANT_EXPRESSION' and reference.get('operand_ir') == 'null':
                origin = 'NULL', reference['value_id'], 0
            if origin:
                add(state, reference['value_id'], origin, set())
        for read in self.reads[key]:
            add(state, read['pointer_value_id'], ('SLOT', read['slot_id'], 0), {read['access_site_id']})
        converged = False
        for _ in range(self.local_rounds):
            changed = False
            for transfer in interface['transfers']:
                proof = {transfer['site']['access_site_id']} if 'site' in transfer else set()
                offset = transfer.get('byte_offset')
                for origin, evidence in source(transfer['source']):
                    changed |= add(state, transfer['target']['value_id'], shifted(origin, offset), evidence | proof)
            for call in interface['calls']:
                call_site = call['site']['access_site_id']
                if call['acquisition_api']:
                    continue
                result = call.get('result')
                if call['percpu_allocation']:
                    if result:
                        changed |= add(state, result['value_id'], ('ALLOCATION', make_id('ALLOCATION_SITE', call_site), 0), {call_site})
                    continue
                if call.get('percpu_free'):
                    actual = next((item['value'] for item in call['arguments'] if item['index'] == 0), None)
                    if actual is not None:
                        meta = dict(access_site_id=call_site, function_id=key[0], module_id=key[1],
                                    operation='free', access_bytes=None, atomic=False, volatile=False)
                        effect_id = make_id('SUMMARY_EFFECT_SITE', meta)
                        effect_meta[effect_id] = meta
                        for origin, evidence in source(actual):
                            changed |= add(effects, effect_id, origin, evidence | {call_site})
                    continue
                target = self.targets.get((key, call_site))
                callee = self.summaries.get(target)
                if target is None or 'pointer_flow' not in self.bodies[target]:
                    if result:
                        changed |= add(state, result['value_id'], ('UNKNOWN', call_site, None), {call_site})
                    continue
                if callee is None:
                    continue
                arguments = {item['index']: item['value'] for item in call['arguments']}
                for returned in callee['returns']:
                    if result:
                        for origin, evidence in substitute(returned, arguments, call_site):
                            changed |= add(state, result['value_id'], origin, evidence)
                for effect in callee['effects']:
                    meta = {name: effect[name] for name in ('access_site_id', 'function_id', 'module_id',
                                                           'operation', 'access_bytes', 'atomic', 'volatile')}
                    if effect.get('slot_id'):
                        meta['slot_id'] = effect['slot_id']
                    effect_id = make_id('SUMMARY_EFFECT_SITE', meta)
                    effect_meta[effect_id] = meta
                    for origin, evidence in substitute(effect, arguments, call_site):
                        changed |= add(effects, effect_id, origin, evidence)
            for access in interface['accesses']:
                site_id = access['site']['access_site_id']
                meta = dict(access_site_id=site_id, function_id=key[0], module_id=key[1],
                            operation=access['operation'], access_bytes=access.get('access_bytes'),
                            atomic=access.get('atomic', False), volatile=access.get('volatile', False))
                effect_id = make_id('SUMMARY_EFFECT_SITE', meta)
                effect_meta[effect_id] = meta
                for origin, evidence in source(access['pointer']):
                    changed |= add(effects, effect_id, origin, evidence | {site_id})
            for write in self.writes[key]:
                meta = dict(access_site_id=write['access_site_id'], function_id=key[0], module_id=key[1],
                            operation='publish', access_bytes=write['slot_width_bytes'],
                            atomic=write['atomic'], volatile=write['volatile'], slot_id=write['slot_id'])
                effect_id = make_id('SUMMARY_EFFECT_SITE', meta)
                effect_meta[effect_id] = meta
                for origin, evidence in source(write['pointer_value']):
                    changed |= add(effects, effect_id, origin, evidence | {write['access_site_id']})
            if not changed:
                converged = True
                break
        truncated |= not converged
        returned = defaultdict(dict)
        for item in interface['returns']:
            site_id = item['site']['access_site_id']
            for origin, evidence in source(item['value']):
                add(returned, 'return', origin, evidence | {site_id})
            if not state[item['value']['value_id']]:
                gap = dict(reason='SUMMARY_RETURN_ORIGIN_UNRESOLVED', access_site_id=site_id)
                gaps[make_id('SUMMARY_GAP', gap)] = gap
        for access in interface['accesses']:
            if not state[access['pointer']['value_id']]:
                gap = dict(reason='SUMMARY_ACCESS_ORIGIN_UNRESOLVED', access_site_id=access['site']['access_site_id'])
                gaps[make_id('SUMMARY_GAP', gap)] = gap
        output_effects = []
        for effect_id, origins in effects.items():
            for origin, evidence in origins.items():
                if origin[0] not in ('LOCAL', 'OTHER', 'NULL'):
                    output_effects.append(dict(effect_meta[effect_id], **origin_record(origin, evidence)))
        return dict(returns=sorted([origin_record(origin, proof) for origin, proof in returned['return'].items()
                                    if origin[0] not in ('LOCAL',)], key=lambda item: json.dumps(item, sort_keys=True)),
                    effects=sorted(output_effects, key=lambda item: json.dumps(item, sort_keys=True)),
                    gaps=sorted(gaps.values(), key=lambda item: json.dumps(item, sort_keys=True)),
                    truncated=truncated, widened=widened)

    def solve(self):
        """按反向依赖重排工作，版本只绑定有限语义，递归依赖版本另列。"""
        pending = deque(sorted(self.bodies))
        queued = set(pending)
        updates = 0
        while pending and updates < self.max_updates:
            key = pending.popleft()
            queued.remove(key)
            value = self.evaluate(key)
            if value['widened']:
                self.widened_bodies.add(key)
            value['widened'] = key in self.widened_bodies
            updates += 1
            self.recomputations[key] += 1
            if self.summaries.get(key) == value:
                continue
            self.summaries[key] = value
            for caller in sorted(self.dependents[key]):
                if caller not in queued:
                    pending.append(caller)
                    queued.add(caller)
        versions = {key: make_id('SUMMARY_VERSION', self.run['analysis_run_id'], key, value)
                    for key, value in self.summaries.items()}
        records = []
        gaps = list(self.missing.values())
        truncated = set(pending)
        for key, value in sorted(self.summaries.items()):
            if value['truncated']:
                truncated.add(key)
            body = self.bodies[key]
            record = dict(value, support_status='AVAILABLE' if 'pointer_flow' in body else 'UNAVAILABLE', function_id=key[0], module_id=key[1], function=body['function'],
                          summary_version=versions[key], recomputations=self.recomputations[key],
                          dependencies=[dict(function_id=target[0], module_id=target[1],
                                             summary_version=versions.get(target))
                                        for target in sorted(self.dependencies[key])],
                          sync_context_references=sorted(self.sync[key]), execution='MAY_EXECUTE',
                          instance_status='NOT_PROVEN')
            records.append(record)
            gaps.extend(dict(gap, function_id=key[0], module_id=key[1]) for gap in value['gaps'])
            if value['widened']:
                gaps.append(dict(reason='SUMMARY_OFFSET_WIDENED', function_id=key[0], module_id=key[1]))
        gaps.extend(dict(reason='SUMMARY_WORK_REMAINS', function_id=key[0], module_id=key[1]) for key in sorted(truncated))
        return dict(schema_version=1, analysis_run_id=self.run['analysis_run_id'],
                    model='FINITE_POINTER_SUMMARIES_V1',
                    fixed_point_scope='INDEXED_UNIQUE_BODIES_SUPPORTED_POINTER_ORIGINS',
                    status='TRUNCATED' if truncated else 'FIXED_POINT_WITHIN_DECLARED_ABSTRACTION',
                    coverage_status='INCOMPLETE', call_instance_scope='DISTINCT_SSA_RESULTS_JOINED_MAY_EFFECTS', updates=updates,
                    budgets=dict(max_updates=self.max_updates, max_offsets=self.max_offsets,
                                 max_facts_per_body=self.max_facts, local_rounds=self.local_rounds),
                    summaries=records, missing_bodies=sorted(self.missing.values(), key=lambda item: json.dumps(item, sort_keys=True)),
                    pending_queue=[dict(function_id=key[0], module_id=key[1]) for key in sorted(truncated)],
                    gaps=sorted(gaps, key=lambda item: json.dumps(item, sort_keys=True)))
