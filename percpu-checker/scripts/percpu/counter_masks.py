"""用固定探针编译当前目标掩码，哈希绑定头文件、配置和编译数据库。"""
from pathlib import Path
import json
import re
import shlex
import subprocess

from percpu.json_io import atomic_json
from percpu.replay import replay_arguments, digest_file, load_commands

MACROS = ('PREEMPT_MASK', 'SOFTIRQ_MASK', 'HARDIRQ_MASK', 'NMI_MASK', 'PREEMPT_NEED_RESCHED',
          'PREEMPT_OFFSET', 'SOFTIRQ_OFFSET', 'SOFTIRQ_DISABLE_OFFSET', 'HARDIRQ_OFFSET', 'NMI_OFFSET')
PROBE = '#include <linux/netdevice.h>\n#include <linux/bottom_half.h>\n' + ''.join(
    f'/* 从目标头文件编译取得 {name}，不运行探针。 */\n'
    f'unsigned long checker_counter_{name}(void);\n'
    f'unsigned long checker_counter_{name}(void)\n{{\n    return (unsigned long)({name});\n}}\n'
    for name in MACROS)


def extract_constants(ir):
    """每个固定函数必须有唯一 i64 常量返回，拒绝动态值、重复函数和缺项。"""
    result = {}
    for name in MACROS:
        bodies = re.findall(r'define[^\n]*@checker_counter_' + name + r'\([^\n]*\{(.*?)\n}', ir, re.S)
        if len(bodies) != 1:
            raise ValueError('COUNTER_PROBE_FUNCTION_NOT_UNIQUE:' + name)
        returns = re.findall(r'\bret i64 (\d+)\b', bodies[0])
        if len(returns) != 1 or len(re.findall(r'\bret\b', bodies[0])) != 1:
            raise ValueError('COUNTER_PROBE_CONSTANT_RETURN_REQUIRED:' + name)
        result[name] = int(returns[0])
        if result[name] >= 2**32:
            raise ValueError('COUNTER_PROBE_CONSTANT_OUT_OF_RANGE:' + name)
    return result


def compile_masks(database, config, output):
    """使用真实 dev.c 参数生成独立产物与依赖文件；输出目录不可覆盖。"""
    database = Path(database).resolve()
    config = Path(config).resolve()
    output = Path(output).resolve()
    configuration = set(config.read_text().splitlines())
    if not {'CONFIG_X86_64=y', 'CONFIG_SMP=y', 'CONFIG_PREEMPT_COUNT=y'} <= configuration or 'CONFIG_PREEMPT_RT=y' in configuration:
        raise ValueError('COUNTER_PROBE_TARGET_UNSUPPORTED')
    entries = [item for item in load_commands(database) if Path(item['file']).as_posix().endswith('/net/core/dev.c')]
    if len(entries) != 1:
        raise ValueError('COUNTER_COMPILE_COMMAND_NOT_UNIQUE')
    original = entries[0]
    before = {str(path): digest_file(path) for path in (database, config)}
    output.mkdir(parents=True, exist_ok=False)
    probe = output / 'probe.c'
    probe.write_text(PROBE)
    command = replay_arguments(original, output / 'probe.ll')
    if command.count(original['file']) != 1 or command.count('-c') != 1:
        raise ValueError('COUNTER_COMPILE_COMMAND_SHAPE_UNSUPPORTED')
    command[command.index(original['file'])] = str(probe)
    command.remove('-c')
    command.extend(['-S', '-MD', '-MF', str(output / 'probe.d')])
    with (output / 'compile.log').open('w') as stream:
        subprocess.run(command, cwd=original['directory'], stdout=stream, stderr=subprocess.STDOUT, check=True, timeout=120)
    constants = extract_constants((output / 'probe.ll').read_text())
    dependency = (output / 'probe.d').read_text().replace('\\\n', '')
    if ': ' not in dependency:
        raise ValueError('COUNTER_DEPENDENCY_FILE_INVALID')
    paths = [Path(original['directory']) / name for name in shlex.split(dependency.split(': ', 1)[1])]
    if not paths:
        raise ValueError('COUNTER_DEPENDENCIES_EMPTY')
    paths.extend([database, config, probe, output / 'probe.ll'])
    if any(digest_file(path) != sha for path, sha in before.items()):
        raise ValueError('COUNTER_INPUT_CHANGED_DURING_COMPILE')
    model = dict(schema_version=1, constants=constants, config_path=str(config), config_sha256=digest_file(config),
                 probe=str(probe), ir=str(output / 'probe.ll'), command=command, directory=original['directory'],
                 input_sha256={str(path.resolve()): digest_file(path) for path in paths},
                 compiler_version=subprocess.check_output([command[0], '--version'], text=True), executed=False)
    atomic_json(output / 'model.json', model)
    return model


def validate_masks(model, config):
    """重查固定探针、真实 IR、依赖和配置；漂移时只输出 Unknown，不猜常量。"""
    try:
        if model.get('schema_version') != 1 or model.get('executed') is not False:
            raise ValueError('COUNTER_MODEL_SCHEMA_INVALID')
        if model['config_sha256'] != digest_file(config) or Path(model['config_path']).resolve() != Path(config).resolve():
            raise ValueError('COUNTER_MODEL_CONFIG_MISMATCH')
        if not model.get('input_sha256'):
            raise ValueError('COUNTER_MODEL_DEPENDENCIES_MISSING')
        for path in (model['probe'], model['ir'], model['config_path']):
            if str(Path(path).resolve()) not in model['input_sha256']:
                raise ValueError('COUNTER_MODEL_INPUT_NOT_HASHED')
        if any(digest_file(path) != sha for path, sha in model['input_sha256'].items()):
            raise ValueError('COUNTER_MODEL_INPUT_DRIFT')
        if Path(model['probe']).read_text() != PROBE:
            raise ValueError('COUNTER_MODEL_PROBE_NOT_REVIEWED')
        if extract_constants(Path(model['ir']).read_text()) != model['constants']:
            raise ValueError('COUNTER_MODEL_CONSTANTS_MISMATCH')
    except (OSError, KeyError, TypeError, ValueError) as error:
        return dict(result='Unknown', reason=str(error), retain_candidate=True)
    return dict(result='VALIDATED_TARGET_CONSTANTS', constants=model['constants'],
                protocol_invariant_proven=False)
