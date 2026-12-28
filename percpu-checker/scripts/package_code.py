#!/usr/bin/env python3
"""创建或校验代码交付包，保留原始源码与历史证据，不运行实验。"""
import argparse
import json
from pathlib import Path

from percpu.delivery import create_package, verify_package


def main():
    """外部配置、编译数据库和证据按用户明确列出的路径锁定。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('action', choices=('create', 'verify'))
    parser.add_argument('--root', type=Path, default=Path(__file__).resolve().parents[1])
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--external-input', type=Path, action='append', default=[])
    parser.add_argument('--check-external', action='store_true')
    args = parser.parse_args()
    if args.action == 'create':
        result = create_package(args.root, args.output, args.external_input)
    else:
        result = verify_package(args.output, args.check_external)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
