"""有界直接调用的必要标量条件；GFP 位约束不替代入口、睡眠或连续保护证明。"""
from collections import defaultdict
from pathlib import Path
import json

from percpu.identity import make_id
from percpu.predicates import PredicateError
from percpu.replay import digest_file
from percpu.scalar_values import compile_value
from percpu.smt import solve


def probe_mask(raw):
    """读取唯一探针函数的精确单比特返回，拒绝动态、零和复合位值。"""
    functions = [event for event in map(json.loads, raw.read_text().splitlines()) if event.get('kind') == 'function' and event.get('function') == 'checker_gfp_direct_reclaim_value']
    if len(functions) != 1:
        raise ValueError('GFP_PROBE_FUNCTION_NOT_UNIQUE')
    value = functions[0].get('lifetime_trace', {}).get('return_integer')
    if type(value) is not int or value <= 0 or value >= 2 ** 64 or value & (value - 1):
        raise ValueError('GFP_PROBE_FLAG_NOT_EXACT_SINGLE_BIT')
    return value


def create_gfp_model(source, config, probe_source, ir, raw):
    """从真实编译探针的常量返回读取 GFP 位，不在分析器里猜测枚举数值。"""
    value = probe_mask(raw)
    names = ('include/linux/gfp_types.h', 'include/linux/gfp.h', 'include/linux/types.h')
    model = dict(scope='TARGET_COMPILED_GFP_BIT_ONLY_NO_CONTEXT_INFERENCE', config_hash=digest_file(config),
                 source=str(source.resolve()), source_hashes={name: digest_file(source / name) for name in names},
                 direct_reclaim_mask=value, probe_source=str(probe_source.resolve()), probe_source_sha256=digest_file(probe_source),
                 probe_ir=str(ir.resolve()), probe_ir_sha256=digest_file(ir), probe_raw=str(raw.resolve()), probe_raw_sha256=digest_file(raw))
    model['model_id'] = make_id('GFP_CONDITION_MODEL', model)
    return model


def validate_gfp_model(model, config_hash):
    """配置、头文件和探针产物必须一致；失配时只拒绝 GFP 标签，不猜入口。"""
    if not isinstance(model, dict):
        return dict(result='Unknown', reason='GFP_MODEL_NOT_OBJECT')
    try:
        content = {key: value for key, value in model.items() if key != 'model_id'}
        if model.get('scope') != 'TARGET_COMPILED_GFP_BIT_ONLY_NO_CONTEXT_INFERENCE' or model.get('model_id') != make_id('GFP_CONDITION_MODEL', content) or model['config_hash'] != config_hash:
            raise ValueError('GFP_MODEL_ID_OR_CONFIG_MISMATCH')
        if set(model['source_hashes']) != {'include/linux/gfp_types.h', 'include/linux/gfp.h', 'include/linux/types.h'}:
            raise ValueError('GFP_MODEL_HEADER_SET_MISMATCH')
        for relative, digest in model['source_hashes'].items():
            if digest_file(Path(model['source']) / relative) != digest:
                raise ValueError('GFP_MODEL_HEADER_CHANGED')
        for name in ('probe_source', 'probe_ir', 'probe_raw'):
            if digest_file(model[name]) != model[name + '_sha256']:
                raise ValueError('GFP_MODEL_PROBE_CHANGED')
        if probe_mask(Path(model['probe_raw'])) != model['direct_reclaim_mask']:
            raise ValueError('GFP_MODEL_FLAG_MISMATCH')
    except (OSError, KeyError, TypeError, ValueError) as error:
        return dict(result='Unknown', reason=str(error))
    return dict(result='VALIDATED_TARGET_BIT', mask=model['direct_reclaim_mask'], model_id=model['model_id'])


class CallerConditions:
    """每个调用实例有独立参数符号；只对必要条件子集求解，不生成 TASK/HARDIRQ。"""

    def __init__(self, indexed, solver, gfp_model=None, config_hash=None, depth=3, paths=8):
        """保留重复定义和预算缺口，不把未展开调用者当作不存在。"""
        self.solver = solver
        self.depth = depth
        self.paths = paths
        self.functions = defaultdict(list)
        self.callers = defaultdict(list)
        self.definitions = defaultdict(list)
        for event in indexed:
            if event['kind'] == 'function':
                self.functions[event['function_id'], event['module_id']].append(event)
                self.definitions[event['function_id']].append(event)
            elif event['kind'] == 'call_edge':
                self.callers[event.get('callee_id')].append(event)
        self.gfp = validate_gfp_model(gfp_model, config_hash) if gfp_model else dict(result='Unknown', reason='GFP_MODEL_NOT_SUPPLIED')

    def traces(self, key):
        """反向枚举可见直接调用，递归、歧义和超预算明确记为覆盖缺口。"""
        result = []
        pending = [(key, [], {key})]
        truncated = False
        while pending:
            current, edges, active = pending.pop()
            incoming = []
            for edge in self.callers[current[0]]:
                if edge.get('callee_defined'):
                    if edge['module_id'] != current[1]:
                        continue
                elif len(self.definitions[current[0]]) != 1:
                    continue
                incoming.append(edge)
            if not incoming or len(edges) >= self.depth:
                result.append((edges, ['CALLER_DEPTH_BOUND'] if incoming else []))
            else:
                for edge in incoming:
                    parent = edge['function_id'], edge['module_id']
                    if parent in active:
                        result.append((edges + [edge], ['CALLER_RECURSION_BOUND']))
                    else:
                        pending.append((parent, edges + [edge], active | {parent}))
            if len(result) >= self.paths:
                truncated = bool(pending) or len(result) > self.paths
                result = result[:self.paths]
                break
        return result, truncated

    def check(self, candidate):
        """调用条件是附加证据；即使某个实例 UNSAT，也不排除全局候选。"""
        if candidate.get('summary_access_id'):
            return dict(result='Unknown', reason='CALLER_SUMMARY_SCOPE_UNSUPPORTED', infer_context=False)
        key = candidate['function_id'], candidate['module_id']
        definitions = self.functions[key]
        if len(definitions) != 1:
            return dict(result='Unknown', reason='CALLER_TARGET_DEFINITION_AMBIGUOUS_OR_MISSING', infer_context=False)
        traces, truncated = self.traces(key)
        records = []
        for edges, gaps in traces:
            symbols = {}
            clauses = []
            gaps = list(gaps)
            guards = []

            def conditions(data, frame):
                """未知条件不加入断言；可表达的必要条件仍可用于排除这一调用序列。"""
                if data.get('status') != 'OBSERVED':
                    gaps.append(data.get('reason', 'CONTROL_CONDITIONS_NOT_EXPORTED'))
                for condition in data.get('conditions', []):
                    if 'expression' not in condition:
                        gaps.append(condition.get('reason', 'CONTROL_CONDITION_UNKNOWN'))
                        continue
                    value = compile_value(condition['expression'], 1, frame, symbols)
                    bit = f'(= {value} (_ bv1 1))'
                    clauses.append(bit if condition['required'] else '(not ' + bit + ')')
                    guards.append(dict(frame=frame, condition=condition))

            try:
                parameters = definitions[0].get('scalar_parameters', [])
                for parameter in parameters:
                    compile_value({name: parameter[name] for name in ('parameter_index', 'width')}, parameter['width'], 'frame0', symbols)
                conditions(candidate.get('control_conditions', {}), 'frame0')
                for index, edge in enumerate(edges):
                    child = f'frame{index}'
                    parent = f'frame{index + 1}'
                    conditions(edge.get('control_conditions', {}), parent)
                    for argument in edge.get('scalar_arguments', []):
                        if 'expression' not in argument:
                            gaps.append(argument.get('reason', 'SCALAR_ARGUMENT_UNKNOWN'))
                            continue
                        width = argument['width']
                        target = compile_value({name: argument[name] for name in ('parameter_index', 'width')}, width, child, symbols)
                        value = compile_value(argument['expression'], width, parent, symbols)
                        clauses.append(f'(= {target} {value})')
                smt = '(set-logic QF_BV)\n'
                smt += ''.join(f'(declare-fun {name} () (_ BitVec {width}))\n' for name, width in symbols.values())
                smt += ''.join('(assert ' + clause + ')\n' for clause in clauses)
                checked = solve(smt, self.solver)
                flags = []
                if checked['result'] == 'SAT' and self.gfp['result'] == 'VALIDATED_TARGET_BIT':
                    mask = self.gfp['mask']
                    for parameter in parameters:
                        if parameter.get('debug_typedef') != 'gfp_t' or mask >= 2 ** parameter['width']:
                            continue
                        name, width = symbols['frame0', parameter['parameter_index']]
                        set_bit = f'(distinct (bvand {name} (_ bv{mask} {width})) (_ bv0 {width}))'
                        enabled = solve(smt + '(assert ' + set_bit + ')\n', self.solver)
                        disabled = solve(smt + '(assert (not ' + set_bit + '))\n', self.solver)
                        status = 'DISABLED_BY_NECESSARY_CONSTRAINTS' if enabled['result'] == 'UNSAT' else 'REQUIRED_BY_NECESSARY_CONSTRAINTS' if disabled['result'] == 'UNSAT' else 'CONDITIONAL_OR_UNKNOWN'
                        flags.append(dict(parameter_index=parameter['parameter_index'], mask=mask, direct_reclaim=status,
                                          enabled_query=enabled['result'], disabled_query=disabled['result'], inference='NO_TASK_SLEEP_OR_PINNING_INFERENCE'))
                records.append(dict(result=checked['result'], verdict='Unknown', retain_candidate=True,
                                    scalar_model=checked.get('model'), smtlib=smt, necessary_guards=guards,
                                    calls=[{name: edge[name] for name in ('access_site_id', 'function', 'function_id', 'module_id', 'callee', 'callee_id') if name in edge} for edge in edges],
                                    coverage_gaps=sorted(set(gaps)), gfp_flags=flags,
                                    interpretation='necessary scalar constraints only; SAT is not actual execution/context proof; UNSAT applies only to this listed call sequence'))
            except (KeyError, TypeError, ValueError, PredicateError) as error:
                records.append(dict(result='Unknown', reason=str(error), verdict='Unknown', retain_candidate=True))
        return dict(scope='BOUNDED_VISIBLE_DIRECT_CALLER_CONDITIONS', infer_context=False, gfp_model=self.gfp,
                    caller_depth=self.depth, path_limit=self.paths, path_budget_exceeded=truncated, paths=records)
