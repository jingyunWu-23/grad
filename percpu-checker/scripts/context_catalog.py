#!/usr/bin/env python3
"""生成与当前目标源码/配置绑定的 idle 入口契约，保留审阅边界。"""
import argparse
import json
from pathlib import Path

from percpu.source_contexts import create_catalog


def main():
    """只生成受限契约；实际索引消费时还要核对 DWARF 校验和。"""
    parser = argparse.ArgumentParser(description=__doc__)
    for name in ('source', 'config', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--irq-exit', action='store_true', help='额外验证 IRQ 退出契约；阶段已知，TASK/HARDIRQ 分类仍 Unknown')
    args = parser.parse_args()
    catalog = create_catalog(args.source.resolve(), args.config, args.irq_exit)
    if args.output.exists():
        raise ValueError('SOURCE_CONTEXT_CATALOG_ALREADY_EXISTS')
    args.output.parent.mkdir(parents=True, exist_ok=True)
    args.output.write_text(json.dumps(catalog, ensure_ascii=False, indent=2) + '\n')
    print(catalog['catalog_id'])


if __name__ == '__main__':
    main()
