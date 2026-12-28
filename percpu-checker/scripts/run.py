#!/usr/bin/env python3
"""重放编译数据库，每个执行批次独立保存输入、分析器和产物。"""
import argparse
import collections
import concurrent.futures
import datetime
import hashlib
import json
from pathlib import Path
import subprocess
import time
import uuid

from percpu.replay import analyzer_snapshot, anchor_commands, command_key, digest_file, replay_arguments, reference_inventory
from percpu.json_io import atomic_json
from percpu.preprocessor import capture_tokens, token_locations, bind_capture


def command_source(command):
    """返回编译命令实际引用的源码路径。"""
    return str((Path(command['directory']) / command['file']).resolve())


def plan_inputs(database, limit):
    """保留数据库原顺序，并沿用先限制 C 命令数量再去重的选择规则。"""
    records = []
    selected = {}
    c_entries = 0
    for position, command in enumerate(database, 1):
        record = dict(database_entry=position, source=command_source(command))
        if not command['file'].endswith('.c'):
            record['status'] = 'UNSUPPORTED_SOURCE'
        else:
            c_entries += 1
            key = command_key(command)
            record['command_id'] = key
            if limit is not None and c_entries > limit:
                record['status'] = 'EXCLUDED_BY_LIMIT'
            elif key in selected:
                record['status'] = 'DUPLICATE'
                selected[key] = command
            else:
                record['status'] = 'PENDING'
                selected[key] = command
        records.append(record)
    return list(selected.values()), records


def main():
    """按编译数据库筛选目标并发起可恢复扫描，逐单元保存命令与失败。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--database', required=True)
    parser.add_argument('--reference-database', type=Path, help='对照完整命令基准记录遗漏，不自动扩大扫描范围')
    parser.add_argument('--source', required=True)
    parser.add_argument('--scanner', required=True)
    parser.add_argument('--jobs', type=int, default=4)
    parser.add_argument('--limit', type=int)
    parser.add_argument('--output', type=Path)
    parser.add_argument('--config', type=Path)
    parser.add_argument('--linear-traces', action='store_true', help='导出有限直线 SMT 轨迹元数据')
    parser.add_argument('--context-sync', action='store_true', help='导出入口调用路径的同步上下文图')
    parser.add_argument('--macro-expansions', action='store_true', help='双次采集真实预处理 token 展开并绑定本次 IR')
    parser.add_argument('--resource-flow', action='store_true', help='导出有限返回链、局部槽位与共享槽位观测')
    parser.add_argument('--callers-only', action='store_true', help='只生成轻量调用者索引，不作资源漏洞分析')
    parser.add_argument('--lifetime-traces', action='store_true', help='导出有限跨入口生命周期执行证据')
    args = parser.parse_args()
    if args.callers_only and any((args.resource_flow, args.context_sync, args.linear_traces, args.lifetime_traces)):
        parser.error('--callers-only cannot be combined with full analysis exports')
    if args.macro_expansions and not args.config:
        parser.error('--macro-expansions requires --config')
    if args.jobs <= 0:
        parser.error('--jobs must be positive')
    if args.limit is not None and args.limit < 0:
        parser.error('--limit must be nonnegative')
    root = Path(__file__).resolve().parents[1]
    scanner = Path(args.scanner).resolve()
    scanner_options = (['--linear-traces'] if args.linear_traces else []) + (['--context-sync'] if args.context_sync else [])
    if args.callers_only:
        scanner_options.append('--callers-only')
    if args.resource_flow:
        scanner_options.append('--resource-flow')
    if args.lifetime_traces:
        scanner_options.append('--lifetime-traces')
    execution_id = uuid.uuid4().hex
    out = args.output or root / 'results/runs' / execution_id
    out = out.resolve()
    # 一个输出目录对应一个批次，避免覆盖历史 manifest 和结果。
    out.mkdir(parents=True, exist_ok=False)
    ir = out / 'ir'
    ir.mkdir()
    database_bytes = Path(args.database).read_bytes()
    database_commands = anchor_commands(json.loads(database_bytes), args.database)
    commands, inputs = plan_inputs(database_commands, args.limit)
    inventory = None
    if args.reference_database:
        reference_bytes = args.reference_database.read_bytes()
        inventory = reference_inventory(database_commands, anchor_commands(json.loads(reference_bytes), args.reference_database))
        inventory['database_sha256'] = hashlib.sha256(reference_bytes).hexdigest()
        inventory['database'] = str(args.reference_database.resolve())
    input_count = sum(item['status'] in ('PENDING', 'DUPLICATE') for item in inputs)
    pending = {item['command_id']: item for item in inputs if item['status'] == 'PENDING'}
    cpuhp_sources = {name:digest_file(Path(args.source) / name) for name in
                     (
                         'include/linux/cpuhotplug.h',
                         'kernel/cpu.c',
                         'Documentation/core-api/cpu_hotplug.rst'
                     )
                     if (Path(args.source) / name).is_file()}
    snapshot = {
        'schema_version': 1, 'execution_id': execution_id,
        'started_at': datetime.datetime.now(datetime.timezone.utc).isoformat(),
        'database': str(Path(args.database).resolve()),
        'database_sha256': hashlib.sha256(database_bytes).hexdigest(),
        'source': str(Path(args.source).resolve()),
        'config_sha256': digest_file(args.config) if args.config else None,
        'cpuhp_sources': cpuhp_sources,
        'cpuhp_sources_verified': None,
        'analyzer': analyzer_snapshot(root, scanner),
        'scanner_options': scanner_options,
        'reference_inventory': inventory,
        'macro_expansions': args.macro_expansions,
        'input_commands': input_count, 'unique_commands': len(commands),
    }
    (out / 'execution.json').write_text(json.dumps(snapshot, ensure_ascii=False, indent=2))
    ledger = dict(schema_version=1, execution_id=execution_id,
                  database_sha256=snapshot['database_sha256'],
                  config_sha256=snapshot['config_sha256'], limit=args.limit,
                  scope='SUPPLIED_COMPILATION_DATABASE',
                  missing_database_entries='COMPARED_WITH_REFERENCE' if inventory else 'UNKNOWN_WITHOUT_REFERENCE_INVENTORY',
                  reference_inventory=inventory,
                  manifest='manifest.jsonl', completed=False, inputs=inputs)
    atomic_json(out / 'input-ledger.json', ledger)

    def run(command):
        """为完整编译命令创建独立 IR 及事件输出，避免不同输入共用产物。"""
        key = command_key(command)
        source_path = Path(command_source(command))
        source_hash = digest_file(source_path) if source_path.is_file() else None
        bc = ir / (key + '.bc')
        new = replay_arguments(command, bc)
        before = initial = None
        if args.macro_expansions:
            before = capture_tokens(command, focus_source=True)
            initial = token_locations(before['data'], command['directory'], args.source)
        try:
            result = subprocess.run(new, cwd=command['directory'],
                                    stdout=subprocess.PIPE, stderr=subprocess.STDOUT)
        except OSError as error:
            result = subprocess.CompletedProcess(new, -1, stdout=str(error).encode())
        (out / (key + '.compile.log')).write_bytes(result.stdout)
        record = {'source': command_source(command), 'directory': command['directory'],
                  'command_id': key, 'execution_id': execution_id, 'ir': str(bc),
                  'compile_command': new, 'compile_returncode': result.returncode}
        record['cpuhp_sources'] = cpuhp_sources
        if result.returncode == 0:
            index = out / (key + '.jsonl')
            with index.open('w') as output:
                scan_command = [str(scanner), str(bc)] + scanner_options
                try:
                    scan = subprocess.run(scan_command, stdout=output,
                                          stderr=subprocess.PIPE)
                except OSError as error:
                    scan = subprocess.CompletedProcess(scan_command, -1, stderr=str(error).encode())
            record.update(scan_returncode=scan.returncode,
                          scan_error=scan.stderr.decode(errors='replace'), index=str(index),
                          ir_sha256=digest_file(bc) if bc.is_file() else None,
                          scan_command=scan_command)
        if args.macro_expansions and record.get('scan_returncode') == 0:
            after = capture_tokens(command, focus_source=True)
            final = token_locations(after['data'], command['directory'], args.source)
            evidence = bind_capture(before, after, initial, final, key, record['ir_sha256'], snapshot['config_sha256'])
            path = out / (key + '.macros.json')
            atomic_json(path, evidence)
            record.update(macro_expansions=str(path), macro_expansions_sha256=digest_file(path))
        record['source_sha256'] = source_hash
        record['source_unchanged'] = source_hash is not None and source_path.is_file() and digest_file(source_path) == source_hash
        if record.get('scan_returncode') == 0:
            record['index_sha256'] = digest_file(record['index'])
        return record

    start = time.monotonic()
    counts = collections.Counter()
    subsystems = {}
    with (out / 'manifest.jsonl').open('w') as manifest, \
            concurrent.futures.ThreadPoolExecutor(max_workers=args.jobs) as pool:
        futures = [pool.submit(run, command) for command in commands]
        for number, future in enumerate(concurrent.futures.as_completed(futures), 1):
            record = future.result()
            manifest.write(json.dumps(record, ensure_ascii=False) + '\n')
            manifest.flush()
            entry = pending[record['command_id']]
            if record['compile_returncode'] != 0:
                entry['status'] = 'COMPILE_FAILED'
            elif record.get('scan_returncode') != 0:
                entry['status'] = 'SCAN_FAILED'
            elif record['source_unchanged'] is False:
                entry['status'] = 'INPUT_CHANGED_DURING_REPLAY'
                counts['input_changed'] += 1
            else:
                entry['status'] = 'SCANNED'
            atomic_json(out / 'input-ledger.json', ledger)
            counts['compiled' if record['compile_returncode'] == 0 else 'compile_failed'] += 1
            try:
                subsystem = Path(record['source']).relative_to(Path(args.source).resolve()).parts[0]
            except ValueError:
                subsystem = 'generated'
            stats = subsystems.setdefault(subsystem, collections.Counter())
            stats['translation_units'] += 1
            if record.get('scan_returncode') == 0:
                counts['scanned'] += 1
                with open(record['index']) as events:
                    for line in events:
                        event = json.loads(line)
                        counts[event['kind']] += 1
                        stats[event['kind']] += 1
            if number % 50 == 0:
                print(f'{number}/{len(commands)} {dict(counts)}', flush=True)
    summary = {'execution_id': execution_id, 'elapsed_seconds': time.monotonic() - start,
               'translation_units': len(commands), 'counts': counts, 'subsystems': subsystems,
               'scope': 'current compilation database; counts are per-module occurrences'}
    snapshot['cpuhp_sources_verified'] = all((Path(args.source)/name).is_file() and
                                            digest_file(Path(args.source)/name) == digest for name, digest in cpuhp_sources.items())
    snapshot['completed_at'] = datetime.datetime.now(datetime.timezone.utc).isoformat()
    ledger['completed'] = True
    atomic_json(out / 'input-ledger.json', ledger)
    (out/'execution.json').write_text(json.dumps(snapshot, ensure_ascii=False, indent=2))
    (out / 'summary.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2))
    print(json.dumps(summary, ensure_ascii=False), flush=True)
    return 0 if counts['scanned'] == len(commands) and not counts['input_changed'] else 1


if __name__ == '__main__':
    raise SystemExit(main())
