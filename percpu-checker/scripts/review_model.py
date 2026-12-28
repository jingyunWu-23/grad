#!/usr/bin/env python3
"""调用在线兼容模型复核单请求或请求目录，保存可重用的响应和离线 bundle。"""
import argparse
from collections import Counter
from pathlib import Path

from percpu.json_io import atomic_json
from percpu.model_interface import strict_json
from percpu.online_model import create_provider, run_online, ProviderError
from percpu.reporting import relative_path


def review_requests(paths, provider, output, limit=20):
    """只消费显式列出的已有请求；超出文件预算保留延期列表，不构造初值或实例。"""
    if type(limit) is not int or limit < 1:
        raise ValueError('LLM_FILE_LIMIT_INVALID')
    paths = [Path(path).resolve() for path in paths]
    identities = [path.parent.name for path in paths[:limit]]
    if len(identities) != len(set(identities)):
        raise ValueError('LLM_REQUEST_DIRECTORY_IDS_DUPLICATED')
    output = Path(output).resolve()
    output.mkdir(parents=True, exist_ok=False)
    bundle = {}
    records = []
    for path in paths[:limit]:
        identifier = path.parent.name
        destination = output / 'responses' / identifier
        validation = run_online(strict_json(path.read_text()), provider, destination)
        response = destination / 'llm_output.json'
        if response.is_file():
            bundle[identifier] = dict(response=str(response.relative_to(output)))
        records.append(dict(request_id=identifier, input=relative_path(path, output),
                            validation_code=validation['code'], accepted=validation['accepted'],
                            verdict=validation['verdict'], retain_candidate=validation['retain_candidate']))
        # 每次调用后保存，意外中止时已生成的离线响应仍可复用。
        atomic_json(output / 'offline-bundle.json', bundle)
        atomic_json(output / 'summary.json', dict(path_base='SUMMARY_DIRECTORY', records=records, discovered=len(paths), processed=len(records),
            deferred=[relative_path(item, output) for item in paths[limit:]], provider=provider.metadata(),
            validation_counts=dict(Counter(item['validation_code'] for item in records)),
            confirmed_vulnerabilities=0))
    if not paths:
        atomic_json(output / 'offline-bundle.json', {})
        atomic_json(output / 'summary.json', dict(path_base='SUMMARY_DIRECTORY', records=[], discovered=0, processed=0, deferred=[],
            provider=provider.metadata(), validation_counts={}, confirmed_vulnerabilities=0))
    return records


def main():
    """配置模型地址和凭据来源；默认最多复核 20 份文件，HTTP 总次数另受配置约束。"""
    parser = argparse.ArgumentParser(description=__doc__)
    group = parser.add_mutually_exclusive_group(required=True)
    group.add_argument('--input', type=Path, help='单个 input.json，建议保留 requests/请求ID/input.json 目录布局')
    group.add_argument('--requests', type=Path, help='统一分析生成的 requests/，只读取其直接子目录的 input.json')
    parser.add_argument('--llm-config', type=Path, required=True)
    parser.add_argument('--env-file', type=Path, help='显式读取本地 .env，系统环境变量优先')
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--limit', type=int, default=20)
    args = parser.parse_args()
    if args.limit < 1:
        parser.error('--limit must be positive')
    if args.output.exists():
        parser.error('output already exists; select a new directory')
    if args.input:
        if not args.input.is_file():
            parser.error('input file does not exist')
        paths = [args.input]
    else:
        if not args.requests.is_dir():
            parser.error('requests directory does not exist')
        paths = sorted(args.requests.glob('*/input.json'))
    try:
        provider = create_provider(args.llm_config, args.env_file)
        records = review_requests(paths, provider, args.output, args.limit)
    except ProviderError as error:
        parser.exit(2, str(error) + '\n')
    print(f'Saved {len(records)} semantic reviews; HTTP requests={provider.requests_sent}; no vulnerability auto-confirmed')
    return 0 if all(item['accepted'] for item in records) else 1


if __name__ == '__main__':
    raise SystemExit(main())
