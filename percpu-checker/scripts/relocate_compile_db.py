#!/usr/bin/env python3
"""为现有 Kbuild 命令生成以数据库和命令工作目录为基准的相对路径。"""
import argparse
import os
from pathlib import Path
import re

from percpu.json_io import atomic_json
from percpu.replay import command_arguments, load_commands


def relocate(commands, old_source, source, old_build, build, destination):
    """只映射已声明的源码和构建根，保留参数中的路径后缀。"""
    roots = {str(old_source): source, str(old_build): build}
    pattern = re.compile('(?:' + '|'.join(re.escape(root) for root in sorted(roots, key=len, reverse=True))
                         + r')(?=[/=]|$)')
    rows = []
    for command in commands:
        previous = Path(command['directory'])
        directory = build / previous.relative_to(old_build)

        def relocate_path(match):
            return os.path.relpath(roots[match[0]], directory)

        def convert(value):
            return pattern.sub(relocate_path, value)

        arguments = command_arguments(command)
        # 绝对编译器路径须由容器自己的工具链提供。
        if Path(arguments[0]).is_absolute():
            raise ValueError(f'Use a compiler on PATH: {arguments[0]}')
        row = dict(command, directory=os.path.relpath(directory, destination.parent),
                   file=convert(command['file']), arguments=[convert(arg) for arg in arguments])
        row.pop('command', None)
        if 'output' in row:
            row['output'] = convert(row['output'])
        if Path(row['file']).is_absolute() or ('output' in row and Path(row['output']).is_absolute()):
            raise ValueError(f'Unmapped compilation path: {row["file"]}')
        rows.append(row)
    return rows


def main():
    """生成独立数据库并保留原输入供历史运行核验。"""
    parser = argparse.ArgumentParser(description=__doc__)
    for option in ('database', 'old-source', 'source', 'old-build', 'build', 'output'):
        parser.add_argument('--' + option, type=Path, required=True)
    args = parser.parse_args()
    output = args.output.resolve()
    if output == args.database.resolve():
        parser.error('--output must differ from --database')
    rows = relocate(load_commands(args.database), args.old_source.resolve(), args.source.resolve(),
                    args.old_build.resolve(), args.build.resolve(), output)
    atomic_json(output, rows)
    print(f'{len(rows):,} commands: {args.output}')


if __name__ == '__main__':
    main()
