#!/usr/bin/env python3
"""用目标内核的真实编译参数提取 CPUHP 枚举，不在分析器中硬编码状态号。"""
import argparse
import json
from pathlib import Path
import re
import subprocess

from percpu.cpuhp import catalog_id, source_hashes, REMOVAL_CONTRACT
from percpu.replay import digest_file, replay_arguments


def create_catalog(manifest, output):
    """重放 softirq 的目标编译参数提取真实 CPUHP 枚举，并绑定源码及配置哈希。"""
    records = [json.loads(line) for line in Path(manifest).read_text().splitlines()]
    original = next(record for record in records if record['source'].endswith('/kernel/softirq.c'))
    root = Path(original['source']).parents[1]
    before = source_hashes(root)
    header = (root / 'include/linux/cpuhotplug.h').read_text()
    enum = re.search(r'enum\s+cpuhp_state\s*\{(.*?)\};', header, re.S).group(1)
    enum = re.sub(r'/\*.*?\*/', '', enum, flags=re.S)
    names = re.findall(r'^\s*(CPUHP_[A-Z0-9_]+)\b', enum, re.M)
    if len(set(names)) != len(names) or not names:
        raise ValueError('unrecognized CPUHP enum names')
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    source, ir = output / 'states.c', output / 'states.bc'
    source.write_text('#include <linux/cpuhotplug.h>\nextern const int checker_cpuhp_values[];\n'
                      'const int checker_cpuhp_values[] = {' + ','.join(names) + '};\n')
    arguments = [str(source) if argument == original['source'] else argument
                 for argument in original['compile_command'] if argument != '-emit-llvm']
    command = replay_arguments(dict(arguments=arguments), ir)
    compiled = subprocess.run(command, cwd=original['directory'], capture_output=True, text=True)
    (output / 'compile.log').write_text(compiled.stdout + compiled.stderr)
    compiled.check_returncode()
    text = subprocess.check_output(['llvm-dis-23', str(ir), '-o', '-'], text=True)
    (output / 'states.ll').write_text(text)
    array = re.search(
        r'@checker_cpuhp_values\s*=.*?\[' + str(len(names)) + r' x i32\]\s*\[([^\]]+)\]',
        text
    )
    if not array:
        raise ValueError('CPUHP array unavailable in compiled IR')
    values = [int(value) for value in re.findall(r'i32\s+(-?\d+)', array.group(1))]
    if len(values) != len(names) or source_hashes(root) != before:
        raise ValueError('CPUHP values or source snapshot changed during compilation')
    config = Path(original['directory']) / '.config'
    features = dict(re.findall(r'^(CONFIG_(?:SMP|HOTPLUG_CPU))=(\w+)$', config.read_text(), re.M))
    result = dict(model_version='CPUHP_FIXED_STATES_V1', state_values=dict(zip(names, values)),
                  removal_contract=REMOVAL_CONTRACT,
                  config_features=features,
                  config_hash=digest_file(config), source_hashes=before, compile_command=command,
                  ir_sha256=digest_file(ir), compiler_version=subprocess.check_output(
                      [command[0], '--version'],
                      text=True
                  ).splitlines()[0],
                  semantics='successful single-instance transitions; active unchanged registration; fixed states only',
                  state_origin='COMPILED_TARGET_KERNEL_HEADER')
    result['catalog_id'] = catalog_id(result)
    (output / 'catalog.json').write_text(json.dumps(result, ensure_ascii=False, indent=2))
    return result


def main():
    """生成固定目标的 CPUHP 契约目录，拒绝覆盖既有输出。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', type=Path, default=Path('results/manifest.jsonl'))
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    model = create_catalog(args.manifest, args.output)
    print(json.dumps(dict(catalog_id=model['catalog_id'], states=len(model['state_values']))))


if __name__ == '__main__':
    main()
