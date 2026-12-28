#!/usr/bin/env python3
"""检查模块分析交付的一致性；结果不代表真实漏洞发现或完整覆盖验收。"""
import argparse
import json
from pathlib import Path

from percpu.json_io import atomic_json
from percpu.module_delivery import verify_module_delivery


def main():
    """按实际文件核对哈希和身份，可选择保存机器核对记录。"""
    parser = argparse.ArgumentParser(description=__doc__)
    parser.add_argument('--analysis', type=Path, required=True)
    parser.add_argument('--output', type=Path)
    args = parser.parse_args()
    result = verify_module_delivery(args.analysis)
    if args.output:
        if args.output.exists():
            raise ValueError('module delivery verification output already exists')
        atomic_json(args.output, result)
    print(json.dumps(result, ensure_ascii=False))


if __name__ == '__main__':
    main()
