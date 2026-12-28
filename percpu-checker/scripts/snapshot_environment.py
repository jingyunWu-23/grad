#!/usr/bin/env python3
"""记录实际工具链、源码包与配置，未核验的来源和运行模式明确留空。"""
import argparse
import datetime
import json
import importlib.metadata
from pathlib import Path
import platform
import shutil
import subprocess

from percpu.replay import digest_file


def main():
    """保存源码、配置和工具身份，作为后续分析输入漂移检查的依据。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--source', type=Path, required=True)
    parser.add_argument('--build', type=Path, required=True)
    parser.add_argument('--archive', type=Path)
    parser.add_argument('--origin-url')
    parser.add_argument('--output', type=Path, required=True)
    args = parser.parse_args()
    tools = {}
    for name in ('clang-23', 'llvm-config-23', 'python3'):
        executable = Path(shutil.which(name)).resolve()
        tools[name] = dict(path=str(executable), sha256=digest_file(executable),
                         version=subprocess.check_output(
                             [name, '--version'],
                             text=True
                         ).splitlines()[0])
    config = (args.build/'.config').read_text().splitlines()
    keys = ('CONFIG_X86_64', 'CONFIG_SMP', 'CONFIG_NR_CPUS', 'CONFIG_HOTPLUG_CPU',
          'CONFIG_PREEMPT_RT', 'CONFIG_PREEMPT', 'CONFIG_PREEMPT_LAZY', 'CONFIG_PREEMPT_DYNAMIC',
          'CONFIG_PREEMPT_COUNT', 'CONFIG_PREEMPTION')
    states = {}
    for key in keys:
        states[key] = next((line.split('=', 1)[1] for line in config if line.startswith(key+'=')),
                         'n' if '# '+key+' is not set' in config else 'ABSENT_FROM_CONFIG')
    files = {str(path):digest_file(path) for path in (
        args.source/'Makefile',
        args.build/'.config',
        args.build/'compile_commands.json'
    )}
    if args.archive:
        files[str(args.archive)] = digest_file(args.archive)
    package_lines = subprocess.check_output(
        ['dpkg-query', '-W', '-f=${binary:Package}\t${Version}\n'], text=True).splitlines()
    packages = dict(line.split('\t', 1) for line in package_lines)
    result = dict(packages=packages, jsonschema_version=importlib.metadata.version('jsonschema'),
                recorded_at=datetime.datetime.now(datetime.timezone.utc).isoformat(),
                host=platform.platform(), tools=tools, files=files, config=states,
                source_origin_url=args.origin_url, source_origin_status='USER_SUPPLIED' if args.origin_url else 'UNVERIFIED',
                runtime_preempt_mode='UNKNOWN_NOT_INFERRED_FROM_BUILD_CONFIG',
                experiment_scope='x86-64 non-RT intended; verify RT absence against Kconfig before final evaluation')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(result, ensure_ascii=False, indent=2))
    print(str(args.output))


if __name__ == '__main__':
    main()
