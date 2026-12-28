"""执行显式补扫计划并重建摘要，所有循环和重放命令都有预算与输入绑定。"""
import json
from pathlib import Path
import subprocess
import sys

from index_ids import build_index
from percpu.json_io import atomic_json
from percpu.replay import command_key, digest_file, analyzer_snapshot, load_commands


def continue_summaries(analysis, manifest, database, source_root, config, scanner, output,
                       rounds=4, command_budget=128, jobs=1, entries=None):
    """每轮重放已声明输入及新增依赖，避免把不同源码/配置快照拼接成已验证运行。"""
    if min(rounds, command_budget, jobs) <= 0:
        raise ValueError('supplement budgets must be positive')
    project = Path(__file__).resolve().parents[2]
    analysis, manifest, database, source_root, config, scanner, output = (
        Path(path).resolve() for path in (analysis, manifest, database, source_root, config, scanner, output))
    commands = load_commands(database)
    by_id = {command_key(command): command for command in commands}
    database_hash = digest_file(database)
    scanner_hash = digest_file(scanner)
    config_hash = digest_file(config)
    source_snapshot = analyzer_snapshot(project, scanner)
    output.mkdir(parents=True, exist_ok=False)
    receipt = dict(schema_version=1, scope='BOUNDED_EXPLICIT_SUPPLEMENT_REPLAY',
                   rounds=[], status='RUNNING', database_sha256=database_hash,
                   scanner_sha256=scanner_hash, config_sha256=config_hash,
                   budgets=dict(rounds=rounds, commands_per_round=command_budget),
                   current_analysis=str(analysis), current_manifest=str(manifest), complete=False,
                   review_scope='SOURCE_SUMMARY_REBUILD_RESPONSES_NOT_REUSED',
                   global_safety_proven=False)
    atomic_json(output / 'continuation.json', receipt)
    try:
        for ordinal in range(1, rounds + 1):
            if digest_file(database) != database_hash or digest_file(config) != config_hash or digest_file(scanner) != scanner_hash:
                raise ValueError('supplement input snapshot changed')
            if analyzer_snapshot(project, scanner) != source_snapshot:
                raise ValueError('supplement analyzer implementation changed')
            plan = json.loads((analysis / 'summary-supplement-plan.json').read_text())
            report = json.loads((analysis / 'report.json').read_text())
            index = Path(report['input_index'])
            index = index if index.is_absolute() else analysis / index
            run = json.loads((index / 'run.json').read_text())
            if (report['analysis_run_id'] != run['analysis_run_id'] or
                    report['input_index_sha256'] != plan['input_index_sha256'] or plan['database_sha256'] != database_hash or plan['analysis_run_id'] != run['analysis_run_id'] or
                    plan['input_index_sha256'] != digest_file(index / 'events.jsonl') or
                    run['config_hash'] != config_hash):
                raise ValueError('supplement plan input binding mismatch')
            execution = run.get('execution') or {}
            if execution.get('source') != str(source_root) or execution.get('config_sha256') != config_hash:
                raise ValueError('supplement source root or config snapshot mismatch')
            contracts = report.get('entry_contracts')
            inherited_entries = None
            if entries is None:
                if not contracts:
                    raise ValueError('supplement requires explicit entries for legacy analysis')
                inherited_entries = (analysis / contracts['file']).resolve()
                if not inherited_entries.is_relative_to(analysis) or digest_file(inherited_entries) != contracts['sha256']:
                    raise ValueError('supplement entry contracts changed')
            coverage = json.loads((analysis / 'coverage.json').read_text())
            if coverage['input_index_sha256'] != plan['input_index_sha256']:
                raise ValueError('supplement coverage input mismatch')
            if execution.get('analyzer', {}).get('scanner_sha256') != scanner_hash:
                raise ValueError('supplement baseline scanner unavailable or changed')
            if not {'--resource-flow', '--context-sync'} <= set(execution.get('scanner_options', [])):
                raise ValueError('supplement baseline requires resource-flow and context-sync')
            records = [json.loads(line) for line in manifest.read_text().splitlines()]
            previous = set()
            expected_sources = {}
            for record in records:
                key = record.get('command_id')
                if key not in by_id:
                    raise ValueError('supplement baseline command missing from database')
                source = (Path(by_id[key]['directory']) / by_id[key]['file']).resolve()
                if (not source.is_relative_to(source_root) or record.get('source_sha256') != digest_file(source) or
                        record.get('source_unchanged') is not True):
                    raise ValueError('supplement baseline source unavailable or changed')
                if record.get('scan_returncode') == 0:
                    for field, hash_field in (('ir', 'ir_sha256'), ('index', 'index_sha256')):
                        if record.get(hash_field) != digest_file(record[field]):
                            raise ValueError('supplement baseline artifact changed')
                previous.add(key)
                expected_sources[key] = record['source_sha256']
            recheck = output / ('baseline-' + str(ordinal))
            build_index(manifest, recheck, str(source_root), run['revision'], config)
            if digest_file(recheck / 'events.jsonl') != plan['input_index_sha256']:
                raise ValueError('supplement manifest does not match analyzed index')
            selected = set(previous)
            for item in plan['sources']:
                path = (source_root / item['source']).resolve()
                if not path.is_relative_to(source_root) or digest_file(path) != item['source_sha256']:
                    raise ValueError('supplement planned source changed')
                for key in item['command_ids']:
                    if key not in by_id or (Path(by_id[key]['directory']) / by_id[key]['file']).resolve() != path:
                        raise ValueError('supplement planned command/source mismatch')
                    selected.add(key)
                    expected_sources[key] = item['source_sha256']
            new = selected - previous
            if not new:
                receipt['status'] = 'NO_EXECUTABLE_NEW_DEPENDENCY'
                break
            if len(selected) > command_budget:
                receipt['status'] = 'COMMAND_BUDGET_EXHAUSTED'
                receipt['pending_command_ids'] = sorted(new)
                break
            folder = output / ('round-' + str(ordinal))
            folder.mkdir()
            replay_database = folder / 'compile_commands.json'
            atomic_json(replay_database, [by_id[key] for key in sorted(selected)])
            replay = folder / 'replay'
            command = [sys.executable, str(project / 'scripts/run.py'), '--database', str(replay_database),
                       '--reference-database', str(database), '--source', str(source_root),
                       '--scanner', str(scanner), '--config', str(config), '--jobs', str(jobs), '--output', str(replay)]
            command.extend(execution['scanner_options'])
            if execution.get('macro_expansions'):
                command.append('--macro-expansions')
            result = subprocess.run(command, capture_output=True, text=True)
            (folder / 'replay.log').write_text(result.stdout + result.stderr)
            step = dict(ordinal=ordinal, new_command_ids=sorted(new), replay_command=command,
                        replay_returncode=result.returncode, replay_log=str(folder / 'replay.log'))
            receipt['rounds'].append(step)
            atomic_json(output / 'continuation.json', receipt)
            if result.returncode != 0:
                receipt['status'] = 'REPLAY_FAILED'
                break
            replayed = [json.loads(line) for line in (replay / 'manifest.jsonl').read_text().splitlines()]
            if {record['command_id'] for record in replayed} != selected:
                raise ValueError('supplement replay command inventory mismatch')
            if any(record['source_sha256'] != expected_sources[record['command_id']] for record in replayed):
                raise ValueError('supplement source changed before replay')
            destination = folder / 'analysis'
            command = [sys.executable, str(project / 'scripts/analyze.py'), '--manifest', str(replay / 'manifest.jsonl'),
                       '--source-root', str(source_root), '--revision', run['revision'], '--config', str(config),
                       '--summary-database', str(database), '--output', str(destination)]
            command.extend(['--solver', str(scanner.parent / 'percpu-smt')])
            command.extend(['--entries', str(Path(entries).resolve() if entries else inherited_entries)])
            for subsystem in coverage.get('rq3_scope', {}).get('irq_entry_subsystems') or []:
                command.extend(['--rq3-irq-subsystem', subsystem])
            result = subprocess.run(command, capture_output=True, text=True)
            (folder / 'analysis.log').write_text(result.stdout + result.stderr)
            step.update(analysis_command=command, analysis_returncode=result.returncode)
            if result.returncode != 0:
                receipt['status'] = 'ANALYSIS_FAILED'
                break
            if (digest_file(database) != database_hash or digest_file(config) != config_hash or
                    digest_file(scanner) != scanner_hash or analyzer_snapshot(project, scanner) != source_snapshot):
                raise ValueError('supplement input snapshot changed during round')
            if any(digest_file(record['source']) != record['source_sha256'] for record in replayed):
                raise ValueError('supplement source changed during round')
            analysis, manifest = destination, replay / 'manifest.jsonl'
            receipt.update(current_analysis=str(analysis), current_manifest=str(manifest))
            summaries = json.loads((analysis / 'function-summaries.json').read_text())
            step.update(analysis_run_id=summaries['analysis_run_id'], missing_bodies=len(summaries['missing_bodies']),
                        pending_summary_tasks=len(summaries['pending_queue']))
            if not summaries['missing_bodies'] and not summaries['pending_queue']:
                receipt['complete'] = True
                receipt['status'] = 'DEPENDENCIES_RESOLVED_WITHIN_DECLARED_ABSTRACTION'
                break
        else:
            receipt['status'] = 'ROUND_BUDGET_EXHAUSTED'
    except Exception as error:
        receipt.update(status='FAILED', error_type=type(error).__name__, error=str(error))
        raise
    finally:
        atomic_json(output / 'continuation.json', receipt)
    return receipt
