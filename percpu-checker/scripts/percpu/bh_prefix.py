"""目标编译探针绑定的有限 NAPI BH 前缀；不把未展开回调当成持续保护。"""
from copy import deepcopy
import hashlib
import json
from pathlib import Path
import re

from percpu.ack_source_audit import ControlGraph, sites
from percpu.identity import make_id
from percpu.json_io import iter_json_lines
from percpu.replay import digest_file
from percpu.source_contexts import function_body


PROBE_SOURCE_SHA256 = '47c0a388900b5f02574c3430b96eed9c054ea78fe93e387255c6a662f0e9f343'
REVIEWED_BODIES = {
    'net/core/dev.c': {'napi_threaded_poll_loop': '2adf55d8105f8bc55e177ec5a9131dc634b53e1e55e10d19dcd72588f3a11b68'},
    'include/linux/filter.h': {
        'bpf_net_ctx_set': 'af2d0405a9c91d3315d35298f4432a4400fdaf8c691b4cc7a4c5fba27957674b',
        'bpf_net_ctx_clear': '38b8774793a5644f8e0f5e4c2b4f74279e3f03d0d6f6ef8ef3d03745b5ac9140',
    },
}
HEADERS = ('include/linux/preempt.h', 'include/linux/bottom_half.h', 'arch/x86/include/asm/preempt.h',
           'include/linux/filter.h', 'include/linux/netdevice.h', 'include/linux/sched.h')
ADD_TEMPLATE = 'asm "addl $1, %gs:$0", "=*m,ri,*m,~{dirflag},~{fpsr},~{flags}"'


def disable_sites(function, count):
    """完整模板、控制全局、双内存实参和精确位宽/常量均须匹配。"""
    result = []
    control = dict(kind='LOCAL_SSA', operand='@__preempt_count')
    for step in sites(function, 'CALL'):
        if step.get('target') != dict(kind='LOCAL_SSA', operand=ADD_TEMPLATE) or 'result' in step:
            continue
        pointers = step.get('pointer_arguments', [])
        integers = step.get('scalar_arguments', [])
        if [item['index'] for item in pointers] != [0, 2] or len(integers) != 1:
            continue
        if any(item.get('value') != control or item.get('raw_address', {}).get('base') != control or item['raw_address'].get('byte_offset') != 0 for item in pointers):
            continue
        scalar = integers[0]
        if scalar.get('parameter_index') == 1 and scalar.get('width') == 32 and scalar.get('expression') == dict(constant_unsigned=str(count), width=32):
            result.append(step)
    return result


def integer_write(function, site):
    """整数写入必须有普通内存元数据；缺少写值不能匹配已审阅的前缀。"""
    block = next(block for block in function['callback_flow']['blocks'] if block['index'] == site['block_index'])
    records = [item for item in block.get('integer_memory', []) if item['instruction_index'] == site['instruction_index'] and item['kind'] == 'WRITE']
    if len(records) != 1 or records[0].get('ordinary') is not True:
        return None
    return {key: records[0][key] for key in ('expression', 'width') if key in records[0]}


def normalize_path(function, path):
    """只消除块编号和局部 SSA 命名；保留全局、实参、地址、写值与分支方向。"""
    names = {}

    def normalize(value):
        """未知外部 SSA 仍保持路径内同一性，不能把不同快照合并。"""
        if isinstance(value, dict):
            if value.get('kind') == 'LOCAL_SSA' and str(value.get('operand', '')).startswith('%'):
                operand = value['operand']
                names.setdefault(operand, 'ssa' + str(len(names)))
                return dict(kind='LOCAL_SSA', operand=names[operand])
            return {key: normalize(item) for key, item in value.items()}
        if isinstance(value, list):
            return [normalize(item) for item in value]
        return value

    result = []
    for step, direction in path:
        kind = step['kind']
        if kind == 'JUMP':
            continue
        keys = {
            'CALL': ('target', 'pointer_arguments', 'scalar_arguments', 'result', 'integer_result_width'),
            'LOAD': ('raw_address', 'result'),
            'WRITE': ('raw_address', 'raw_bytes', 'raw_value'),
            'BRANCH': ('condition',),
        }.get(kind)
        if keys is None:
            raise ValueError('BH_PREFIX_UNSUPPORTED_STEP:' + kind)
        item = dict(kind=kind, **{key: deepcopy(step[key]) for key in keys if key in step})
        if kind == 'WRITE':
            written = integer_write(function, step)
            if written is not None:
                item['integer_write'] = written
        if kind == 'BRANCH':
            item['required'] = direction
        result.append(normalize(item))
    return json.dumps(result, sort_keys=True, separators=(',', ':'))


def prefix_paths(function, begin, end, *, budget=512, limit=16):
    """枚举禁用至使用的全部普通 CFG 前缀；回边、PHI 或预算缺口不生成证明。"""
    graph = ControlGraph(function)
    start = begin['block_index']
    target = end['block_index']
    if start not in graph.dominators.get(target, set()):
        raise ValueError('BH_DISABLE_DOES_NOT_DOMINATE_USE')
    if start == target and begin['instruction_index'] >= end['instruction_index']:
        raise ValueError('BH_DISABLE_NOT_BEFORE_USE')
    if start != target and any(target in graph.walk(next_block, blocked=start) for next_block in graph.edges[target]):
        raise ValueError('BH_USE_REENTRY_WITHOUT_NEW_DISABLE')
    relevant = {number for number in graph.blocks if target in graph.walk(number)}
    steps = graph.blocks[start]['steps']
    position = next(index for index, step in enumerate(steps) if step['instruction_index'] == begin['instruction_index'])
    pending = [(start, position, [], set())]
    completed = []
    operations = 0
    while pending:
        number, position, path, visited = pending.pop()
        marker = number, position
        if marker in visited:
            raise ValueError('BH_PREFIX_CYCLE')
        operations += 1
        if operations > budget:
            raise ValueError('BH_PREFIX_BUDGET')
        block = graph.blocks[number]
        if block.get('pointer_phis'):
            raise ValueError('BH_PREFIX_POINTER_PHI_UNSUPPORTED')
        step = dict(block['steps'][position], block_index=number)
        visited = visited | {marker}
        path = path + [(step, None)]
        if number == target and step['instruction_index'] == end['instruction_index']:
            completed.append(path)
            if len(completed) > limit:
                raise ValueError('BH_PREFIX_PATH_BUDGET')
            continue
        if position + 1 < len(block['steps']):
            pending.append((number, position + 1, path, visited))
        elif step['kind'] in {'JUMP', 'BRANCH'}:
            for destination in graph.edges[number]:
                if destination not in relevant:
                    continue
                selected = path[:-1] + [(step, destination == step.get('true_block'))]
                pending.append((destination, 0, selected, visited))
        elif graph.edges[number]:
            raise ValueError('BH_PREFIX_TERMINATOR_UNSUPPORTED')
    if not completed:
        raise ValueError('BH_NO_PREFIX_PATH')
    return completed


def profile_signatures(function, count, field_offset):
    """从受审阅探针中提取所有首次置位前缀，允许编译器复制终点但不遗漏分支。"""
    disables = disable_sites(function, count)
    if len(disables) != 1:
        raise ValueError('BH_PROBE_DISABLE_NOT_UNIQUE')
    endings = [step for step in sites(function, 'WRITE') if step.get('raw_bytes') == 1 and
               step.get('raw_address', {}).get('byte_offset') == field_offset and
               integer_write(function, step) == dict(expression=dict(constant_unsigned='1', width=8), width=8)]
    if not endings:
        raise ValueError('BH_PROBE_FLAG_STORE_MISSING')
    signatures = []
    for ending in endings:
        signatures.extend(normalize_path(function, path) for path in prefix_paths(function, disables[0], ending))
    return sorted(set(signatures))


def prefix_model_id(model):
    """模型身份使用递归排序后的内容，避免进程哈希种子改变字典顺序。"""
    content = {key: value for key, value in model.items() if key != 'model_id'}
    canonical = json.dumps(content, sort_keys=True, ensure_ascii=False, separators=(',', ':'))
    return make_id('BH_PREFIX_MODEL', canonical)


def create_model(source, config, probe_source, probe_ir, probe_raw):
    """配置、受审阅源码与真实编译探针绑定；不接受任意 C 探针提供的保护结论。"""
    source = Path(source).resolve()
    configuration = set(Path(config).read_text().splitlines())
    if not {'CONFIG_X86_64=y', 'CONFIG_SMP=y', 'CONFIG_PREEMPT_COUNT=y'} <= configuration or 'CONFIG_PREEMPT_RT=y' in configuration:
        raise ValueError('BH_TARGET_CONFIG_UNSUPPORTED')
    if digest_file(probe_source) != PROBE_SOURCE_SHA256:
        raise ValueError('BH_PROBE_SOURCE_NOT_REVIEWED')
    for relative, functions in REVIEWED_BODIES.items():
        text = (source / relative).read_text()
        for name, expected in functions.items():
            body = re.sub(r'\s+', '', function_body(text, name))
            if hashlib.sha256(body.encode()).hexdigest() != expected:
                raise ValueError('BH_REVIEWED_BODY_CHANGED:' + name)
    events = list(iter_json_lines(probe_raw))
    modules = [event for event in events if event['kind'] == 'module']
    if len(modules) != 1 or not modules[0]['triple'].startswith('x86_64-'):
        raise ValueError('BH_PROBE_ARCHITECTURE_MISMATCH')
    functions = [event for event in events if event['kind'] == 'function']
    constants = {}
    for name in ('checker_bh_offset', 'checker_softirq_offset', 'checker_preempt_mask', 'checker_napi_flag_offset'):
        choices = [function for function in functions if function['function'] == name]
        if len(choices) != 1:
            raise ValueError('BH_PROBE_CONSTANT_NOT_UNIQUE')
        value = choices[0].get('lifetime_trace', {}).get('return_integer')
        if type(value) is not int or value < 0:
            raise ValueError('BH_PROBE_CONSTANT_INVALID')
        constants[name] = value
    offset = constants['checker_bh_offset']
    unit = constants['checker_softirq_offset']
    if unit <= 1 or unit & (unit - 1) or offset != 2 * unit or constants['checker_preempt_mask'] != unit - 1:
        raise ValueError('BH_PROBE_COUNT_LAYOUT_UNSUPPORTED')
    profile = [function for function in functions if function['function'] == 'checker_bh_profile']
    if len(profile) != 1:
        raise ValueError('BH_PROBE_PROFILE_NOT_UNIQUE')
    algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(profile[0].get('source_checksum_kind'))
    if not algorithm or hashlib.new(algorithm, Path(probe_source).read_bytes()).hexdigest() != profile[0].get('source_checksum'):
        raise ValueError('BH_PROBE_SOURCE_IR_MISMATCH')
    probe_function = dict(profile[0], function_id=make_id('BH_PROBE_FUNCTION', digest_file(probe_ir)),
                          module_id=make_id('BH_PROBE_MODULE', digest_file(probe_ir)))
    model = dict(scope='REVIEWED_NAPI_PREFIX_ONLY_NORMAL_LLVM_CFG', source=str(source), config_hash=digest_file(config),
                 config=str(Path(config).resolve()), constants=constants,
                 source_hashes={name: digest_file(source / name) for name in sorted(set(HEADERS) | set(REVIEWED_BODIES))},
                 probe={name: dict(path=str(Path(path).resolve()), sha256=digest_file(path)) for name, path in
                        [('source', probe_source), ('ir', probe_ir), ('raw', probe_raw)]},
                 signatures=profile_signatures(probe_function, offset, constants['checker_napi_flag_offset']))
    model['model_id'] = prefix_model_id(model)
    return model


def validate_model(model, config_hash):
    """重新生成模型并核对全部探针/源哈希；错误配置或修改后重算 ID 也不自动可信。"""
    try:
        if model['config_hash'] != config_hash:
            raise ValueError('BH_MODEL_CONFIG_MISMATCH')
        for name, artifact in model['probe'].items():
            if digest_file(artifact['path']) != artifact['sha256']:
                raise ValueError('BH_PROBE_ARTIFACT_CHANGED:' + name)
        if any(digest_file(Path(model['source']) / name) != value for name, value in model['source_hashes'].items()):
            raise ValueError('BH_SOURCE_CHANGED')
        rebuilt = create_model(model['source'], model['config'], *(model['probe'][name]['path'] for name in ('source', 'ir', 'raw')))
        if rebuilt != model:
            raise ValueError('BH_MODEL_CONTENT_MISMATCH')
    except (OSError, ValueError, KeyError, TypeError) as error:
        return dict(result='Unknown', reason=str(error))
    return dict(result='VALIDATED_TARGET_BH_PREFIX_MODEL', model_id=model['model_id'])


def match_candidate(function, candidate, model):
    """匹配完整调用前缀并检查实际获取点；单个 BH add 不足以排除候选。"""
    if candidate.get('offset_status') != 'KNOWN' or candidate.get('provenance_status') != 'RESOLVED_WITHIN_MODEL' or candidate.get('provenance_alternatives'):
        raise ValueError('BH_CANDIDATE_ORIGIN_NOT_UNIQUE')
    starts = disable_sites(function, model['constants']['checker_bh_offset'])
    if len(starts) != 1:
        raise ValueError('BH_TARGET_DISABLE_NOT_UNIQUE')
    endings = [step for step in sites(function, 'WRITE') if step['block_index'] == candidate['block_index'] and
               step['instruction_index'] == candidate['instruction_index']]
    if len(endings) != 1 or candidate.get('symbol') != 'softnet_data' or candidate.get('cpu_selector') != 'CURRENT_AT_ACQUIRE':
        raise ValueError('BH_TARGET_RESOURCE_OR_STORE_MISMATCH')
    end = endings[0]
    if candidate.get('byte_offset') != model['constants']['checker_napi_flag_offset'] or candidate.get('access_bytes') != 1:
        raise ValueError('BH_TARGET_FIELD_MISMATCH')
    paths = prefix_paths(function, starts[0], end)
    signatures = sorted(set(normalize_path(function, path) for path in paths))
    if signatures != model['signatures']:
        raise ValueError('BH_COMPLETE_PREFIX_DOES_NOT_MATCH_PROBE')
    acquire = candidate['acquire_block_index'], candidate['acquire_instruction_index']
    for path in paths:
        positions = [(step['block_index'], step['instruction_index']) for step, direction in path]
        # 纯 GEP 等无副作用指令不会出现在 effect 流中，但仍有真实指令坐标。
        block_positions = [position for block, position in positions if block == acquire[0]]
        inside = block_positions and min(block_positions) <= acquire[1] <= max(block_positions)
        if not inside or acquire == positions[-1]:
            raise ValueError('BH_ACQUIRE_NOT_INSIDE_PREFIX')
    return dict(result='MATCHED_TARGET_BH_PREFIX', model_id=model['model_id'],
                path_count=len(paths), disable_site=starts[0], use_site=end, acquire_point=acquire,
                continuous_bh_protection_for_reviewed_prefix=True,
                scope='REVIEWED_NAPI_SOURCE_AND_TARGET_NON_RT_NORMAL_CFG_ONLY', verdict='Unknown')


def audit_bh_prefix(events, model, config_hash):
    """只为来源和探针均复核的目标函数生成有限证书；其余候选仍 Unknown。"""
    validation = validate_model(model, config_hash)
    report = dict(model_validation=validation, observations=[], verdict='Unknown')
    if validation['result'] != 'VALIDATED_TARGET_BH_PREFIX_MODEL':
        return report
    functions = [event for event in events if event.get('kind') == 'function' and event['function'] == 'napi_threaded_poll_loop']
    if len(functions) != 1:
        report['reason'] = 'BH_TARGET_FUNCTION_MISSING_OR_AMBIGUOUS'
        return report
    function = functions[0]
    path = Path(model['source']) / 'net/core/dev.c'
    algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(function.get('source_checksum_kind'))
    if not algorithm or Path(function.get('source', '')).resolve() != path or hashlib.new(algorithm, path.read_bytes()).hexdigest() != function.get('source_checksum'):
        report['reason'] = 'BH_TARGET_SOURCE_NOT_BOUND'
        return report
    for candidate in events:
        if candidate.get('kind') != 'rq1_candidate' or (candidate['function_id'], candidate['module_id']) != (function['function_id'], function['module_id']):
            continue
        coordinate = dict(function_id=candidate['function_id'], module_id=candidate['module_id'],
                          access_site_id=candidate['access_site_id'], acquire_id=candidate.get('acquire_id'),
                          resource_id=candidate.get('resource_id'), field_id=candidate.get('field_id'))
        try:
            result = match_candidate(function, candidate, model)
        except (ValueError, KeyError, TypeError) as error:
            result = dict(result='Unknown', reason=str(error), verdict='Unknown')
        report['observations'].append(dict(**coordinate, **result))
    return report
