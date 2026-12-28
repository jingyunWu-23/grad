#!/usr/bin/env python3
"""对扫描清单生成带实体 ID 的独立索引，不修改原始记录。"""
import argparse
import hashlib
import json
import sqlite3
from pathlib import Path

from percpu.identity import IdentityCatalog, make_id, relative_source
from percpu.coverage import input_coverage
from percpu.resource_flow import bind_resource_flow


def file_hash(path):
    """流式计算原始输入的 SHA256，不以文件名代替内容身份。"""
    with open(path, 'rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def build_index(manifest, output, source_root, revision, config, *, project_event=None):
    """绑定完整输入快照，并按内容与源码身份合并重复输入。"""
    output.mkdir(parents=True, exist_ok=True)
    records = [json.loads(line) for line in manifest.read_text().splitlines()]
    modules = {}
    for record in records:
        if record.get('scan_returncode') == 0 and record.get('source_unchanged') is not False:
            digest = file_hash(record['ir'])
            modules[(record['source'], digest)] = record
    snapshot = make_id('INPUT', sorted(modules))
    config_hash = file_hash(config)
    catalog = IdentityCatalog(revision, config_hash, snapshot, source_root)
    execution_path = manifest.parent / 'execution.json'
    execution = json.loads(execution_path.read_text()) if execution_path.is_file() else None
    database = sqlite3.connect(output / 'index.sqlite')
    database.executescript('''
        DROP TABLE IF EXISTS events;
        DROP TABLE IF EXISTS entities;
        CREATE TABLE events(site_id TEXT, resource_id TEXT, function_id TEXT,
                            kind TEXT, payload TEXT);
        CREATE TABLE entities(id TEXT PRIMARY KEY, payload TEXT);
        CREATE INDEX events_resource ON events(resource_id);
        CREATE INDEX events_site ON events(site_id);
    ''')
    count = 0
    with (output / 'events.jsonl').open('w') as destination:
        for (source, digest), record in sorted(modules.items()):
            lines = Path(record['index']).read_text().splitlines()
            if record.get('macro_expansions'):
                path = Path(record['macro_expansions'])
                if file_hash(path) != record['macro_expansions_sha256']:
                    raise ValueError('macro expansion evidence changed')
                evidence = json.loads(path.read_text())
                if (evidence['ir_sha256'] != digest or evidence['command_id'] != record['command_id'] or
                        evidence['config_sha256'] != config_hash):
                    raise ValueError('macro expansion input binding mismatch')
                lines.append(json.dumps(dict(kind='macro_expansion_evidence', **evidence)))
            projected = None
            if project_event is not None:
                projected = []
                for line in lines:
                    event = project_event(json.loads(line))
                    if event is not None:
                        projected.append(event)
            sync_contexts = {}
            path_values = {}
            contexts = projected if projected is not None else map(json.loads, lines)
            for context in contexts:
                if context['kind'] == 'function':
                    for path in context.get('linear_trace', {}).get('paths', []):
                        if path['status'] == 'SUPPORTED':
                            for step in path['steps']:
                                if step['kind'] == 'WRITE' and 'value_expression' in step:
                                    key = context['function'], step['block_index'], step['instruction_index']
                                    path_values.setdefault(
                                        key,
                                        {}
                                    )[path['path_id']] = step['value_expression']
                if context['kind'] == 'sync_context':
                    function = catalog.symbol(
                        'FUNCTION',
                        context['function'],
                        context['function_linkage'],
                        source
                    )
                    inputs = [context[key] for key in ('entry_preempt_depth', 'entry_migration_depth',
                              'entry_bh_depth', 'entry_irq_state', 'argument_if_states', 'argument_memory_safe')]
                    sync_contexts[context['context_local_index']] = make_id(
                        'SYNC_CONTEXT', catalog.run_id, digest, function,
                        context.get('context_model_version', 'IF_ALIAS_CONTEXT_V1'), inputs)
            module_events = projected if projected is not None else map(json.loads, lines)
            for event in module_events:
                event['analysis_run_id'] = catalog.run_id
                event['index_schema_version'] = 2
                event['identity_schema_version'] = 2
                event['execution_id'] = record.get('execution_id')
                event['module_id'] = make_id('MODULE', digest)
                if event['kind'] == 'function':
                    event['translation_unit'] = relative_source(source, source_root)
                if event['kind'] == 'module':
                    event['config_hash'] = config_hash
                    event['cpuhp_sources'] = record.get('cpuhp_sources', {})
                    if execution and execution.get('cpuhp_sources_verified') is not True:
                        event['cpuhp_sources'] = {}
                if 'symbol' in event:
                    linkage = event['linkage'] if event['kind'] == 'resource' else event['resource_linkage']
                    event['resource_id'] = catalog.symbol(
                        'RESOURCE',
                        event['symbol'],
                        linkage,
                        source
                    )
                if 'function' in event:
                    function = catalog.symbol(
                        'FUNCTION',
                        event['function'],
                        event['function_linkage'],
                        source
                    )
                    event['function_id'] = function
                    def bind_expression(node):
                        """把标量表达式内的块和指令坐标转换为本模块的实际读取站点 ID。"""
                        if isinstance(node, dict):
                            if set(node) == {'read_block_index', 'read_instruction_index', 'width'}:
                                return dict(read_access_site_id=catalog.access_site(
                                    digest,
                                    function,
                                    node['read_block_index'],
                                    node['read_instruction_index']
                                ),
                                            width=node['width'])
                            return {key: bind_expression(value) for key, value in node.items()}
                        if isinstance(node, list):
                            return [bind_expression(value) for value in node]
                        return node
                    for key in ('stored_value_expression', 'linear_trace', 'control_conditions', 'pointer_flow'):
                        if key in event:
                            event[key] = bind_expression(event[key])
                    position = event['function'], event.get('block_index'), event.get('instruction_index')
                    if event['kind'] == 'access' and position in path_values:
                        event['stored_value_paths'] = bind_expression(path_values[position])
                    if event['kind'] == 'function' and 'lifetime_trace' in event:
                        def bind_lifetime(node):
                            """递归绑定生命周期表达式中的函数与站点，避免跨模块复用裸坐标。"""
                            if isinstance(node, list):
                                return [bind_lifetime(item) for item in node]
                            if not isinstance(node, dict):
                                return node
                            node = {key: bind_lifetime(value) for key, value in node.items()}
                            if 'instruction_index' in node:
                                node['access_site_id'] = catalog.access_site(
                                    digest,
                                    function,
                                    node.get('block_index', 0),
                                    node['instruction_index']
                                )
                            for prefix, kind in [
                                ('handle', 'LIFETIME_HANDLE'),
                                ('lock', 'LIFETIME_LOCK'),
                                ('global', 'LIFETIME_STATIC_OBJECT'),
                                ('domain', 'SRCU_DOMAIN')
                            ]:
                                if prefix + '_symbol' in node:
                                    node[prefix + '_id'] = catalog.symbol(
                                        kind,
                                        node[prefix + '_symbol'],
                                        node[prefix + '_linkage'],
                                        source
                                    )
                            # 回调身份独立于提交 API；同名内部函数仍按源模块隔离。
                            if node.get('kind') == 'DEFERRED_ENQUEUE':
                                node['callback_id'] = catalog.symbol(
                                    'FUNCTION',
                                    node['callback'],
                                    node['callback_linkage'],
                                    source
                                )
                            if node.get('kind') in ('HANDLE_LOAD', 'HANDLE_STORE') and 'handle_symbol' in node:
                                node['slot_global_id'] = catalog.symbol(
                                    'LIFETIME_STATIC_OBJECT', node['handle_symbol'], node['handle_linkage'], source,
                                )
                                node['slot_byte_offset'] = 0
                                node['slot_width_bytes'] = 8
                            if node.get('kind') == 'CALL':
                                node['callee_id'] = catalog.symbol(
                                    'FUNCTION',
                                    node['callee'],
                                    node['callee_linkage'],
                                    source
                                )
                            return node
                        event['lifetime_trace'] = bind_lifetime(bind_expression(event['lifetime_trace']))
                    if event['kind'] == 'function' and 'paths' in event.get('linear_trace', {}):
                        paths = catalog.entities[function].setdefault('branch_paths', [])
                        paths.extend(dict(module_id=event['module_id'], path_id=path['path_id'],
                                          path_conditions=path['path_conditions'])
                                     for path in event['linear_trace']['paths'] if path['status'] == 'SUPPORTED')
                    if 'block_index' in event:
                        event['access_site_id'] = catalog.access_site(
                            digest, function, event['block_index'], event['instruction_index'])
                    if event['kind'] == 'summary_access' or event.get('access_origin') == 'PARAMETER_SUMMARY':
                        event['callee_id'] = catalog.symbol(
                            'FUNCTION', event['callee'], event['callee_linkage'], source)
                        event['callee_access_site_id'] = catalog.access_site(
                            digest, event['callee_id'], event['callee_block_index'], event['callee_instruction_index'])
                        if 'callee_line' in event:
                            location_id = make_id('SOURCE_LOCATION', catalog.run_id,
                                                  event.get(
                                                      'callee_directory',
                                                      ''
                                                  ), event['callee_file'],
                                                  event['callee_line'], event.get(
                                                      'callee_column',
                                                      0
                                                  ))
                            event['callee_source_location_id'] = location_id
                            catalog.entities.setdefault(location_id, {
                                'id': location_id, 'kind':'SOURCE_LOCATION',
                                'analysis_run_id':catalog.run_id, 'file':event['callee_file'],
                                'directory':event.get(
                                    'callee_directory',
                                    ''
                                ), 'line':event['callee_line'],
                                'column':event.get('callee_column', 0),
                                'checksum_kind':event.get('callee_source_checksum_kind'),
                                'checksum':event.get('callee_source_checksum')})
                        # 调用位置与被调指令联合标识摘要实例，不覆盖原调用点身份。
                        event['summary_access_id'] = make_id(
                            'SUMMARY_ACCESS', event['access_site_id'], event['callee'],
                            event['callee_block_index'], event['callee_instruction_index'],
                            event.get('resource_id'))
                    # 尚无入口解析结果，不伪造上下文事件。
                    event['access_event_id'] = None
                    event['context_status'] = 'NOT_ANALYZED'
                bind_resource_flow(event, catalog, digest, source)
                if 'sync_root_context' in event:
                    event['sync_root_context_id'] = sync_contexts[event['sync_root_context']]
                if event['kind'] == 'sync_context':
                    context_id = sync_contexts[event['context_local_index']]
                    event['sync_context_id'] = context_id
                    event['context_status'] = 'COMPUTED_SYNC_CONTEXT'
                    for site in event['sites']:
                        site['access_site_id'] = catalog.access_site(
                            digest, event['function_id'], site['block_index'], site['instruction_index'])
                    for call in event['calls']:
                        call['access_site_id'] = catalog.access_site(
                            digest, event['function_id'], call['block_index'], call['instruction_index'])
                        call['child_sync_context_id'] = sync_contexts[call['child_context']] if call['child_context'] else None
                    catalog.entities.setdefault(context_id, {
                        'id':context_id, 'kind':'SYNC_CONTEXT', 'analysis_run_id':catalog.run_id,
                        'module_id':event['module_id'], 'function_id':event['function_id']})
                if 'line' in event and 'file' in event:
                    location_id = make_id('SOURCE_LOCATION', catalog.run_id,
                                          event.get('directory', ''), event['file'],
                                          event['line'], event.get('column', 0))
                    event['source_location_id'] = location_id
                    catalog.entities.setdefault(location_id, {
                        'id': location_id, 'kind': 'SOURCE_LOCATION',
                        'analysis_run_id': catalog.run_id, 'file': event['file'],
                        'directory': event.get('directory', ''), 'line': event['line'],
                        'column': event.get('column', 0),
                        'checksum_kind': event.get('source_checksum_kind'),
                        'checksum': event.get('source_checksum')})
                if event['kind'] == 'rcu_callback_registration':
                    event['callback_id'] = catalog.symbol(
                        'FUNCTION',
                        event['callback'],
                        event['callback_linkage'],
                        source
                    )
                    if 'domain_symbol' in event:
                        event['domain_id'] = catalog.symbol(
                            'SRCU_DOMAIN',
                            event['domain_symbol'],
                            event['domain_linkage'],
                            source
                        )
                if event['kind'] == 'call_edge':
                    event['callee_id'] = catalog.symbol(
                        'FUNCTION', event['callee'], event['callee_linkage'], source)
                if event['kind'] in ('entry_registration', 'cpuhp_registration'):
                    event['entry_function_id'] = catalog.symbol(
                        'FUNCTION', event['entry_function'], event['entry_function_linkage'], source)
                if 'allocation_function' in event:
                    allocation_function = catalog.symbol(
                        'FUNCTION', event['allocation_function'], event['allocation_function_linkage'], source)
                    allocation_site = catalog.access_site(
                        digest, allocation_function, event['allocation_block_index'],
                        event['allocation_instruction_index'])
                    event['allocation_id'] = make_id('ALLOCATION_SITE', allocation_site)
                    catalog.entities.setdefault(event['allocation_id'], {
                        'id': event['allocation_id'], 'kind': 'ALLOCATION_SITE',
                        'analysis_run_id': catalog.run_id, 'site_id': allocation_site,
                        'object_scope': 'SAME_INVOCATION_SSA_ONLY'})
                if event['kind'] == 'cpuhp_removal_certificate':
                    initializer = catalog.symbol(
                        'FUNCTION',
                        event['registration_function'],
                        event['registration_function_linkage'],
                        source
                    )
                    event['registration_function_id'] = initializer
                    event['registration_site_id'] = catalog.access_site(
                        digest,
                        initializer,
                        event['registration_block_index'],
                        event['registration_instruction_index']
                    )
                    event['publication_site_id'] = catalog.access_site(
                        digest,
                        initializer,
                        event['publication_block_index'],
                        event['publication_instruction_index']
                    )
                    event['state_token_id'] = catalog.symbol(
                        'CPUHP_STATE_TOKEN',
                        event['state_symbol'],
                        event['state_linkage'],
                        source
                    )
                    for callback in event['callbacks']:
                        callback['function_id'] = catalog.symbol(
                            'FUNCTION',
                            callback['function'],
                            callback['linkage'],
                            source
                        )
                    for point in event['remove_sites']:
                        point['access_site_id'] = catalog.access_site(
                            digest,
                            event['function_id'],
                            point['block_index'],
                            point['instruction_index']
                        )
                    event['certificate_id'] = make_id('CPUHP_REMOVE_CERTIFICATE', catalog.run_id, event['module_id'], event['access_site_id'],
                        event['registration_site_id'], event['publication_site_id'], event['state_token_id'])
                if 'handle_symbol' in event:
                    event['handle_id'] = catalog.symbol('LIFETIME_HANDLE', event['handle_symbol'],
                                                         event['handle_linkage'], source)
                    catalog.entities[event['handle_id']]['identity_scope'] = 'STORAGE_CELL_NOT_DYNAMIC_OBJECT'
                resource = event.get('resource_id')
                if resource:
                    target = make_id('TARGET', resource, 'STATIC_PERCPU')
                    event['target_object_id'] = target
                    catalog.entities.setdefault(target, {
                        'id': target, 'kind': 'TARGET', 'resource_id': resource,
                        'object_kind': 'STATIC_PERCPU'})
                    if 'acquire_function' in event:
                        acquire_function = catalog.symbol(
                            'FUNCTION', event['acquire_function'],
                            event['acquire_function_linkage'], source)
                        acquire_site = catalog.access_site(
                            digest, acquire_function, event['acquire_block_index'],
                            event['acquire_instruction_index'])
                        cpu_binding = [event.get(key) for key in ('cpu_selector', 'cpu_operand_status',
                                       'cpu_operand_function', 'cpu_operand', 'cpu_constant_unsigned')]
                        acquire_id = make_id('ACQUIRE', acquire_site, resource, cpu_binding)
                        event['acquire_id'] = acquire_id
                        event['acquire_site_id'] = acquire_site
                        catalog.entities.setdefault(acquire_id, {
                            'id': acquire_id, 'kind': 'ACQUIRE', 'site_id': acquire_site,
                            'resource_id': resource, 'target_object_id': target,
                            'cpu_selector': event.get('cpu_selector', 'UNKNOWN'),
                            'cpu_operand': event.get('cpu_operand'),
                            'cpu_operand_function':event.get('cpu_operand_function'),
                            'cpu_constant_unsigned':event.get('cpu_constant_unsigned'),
                            'identity_scope':'SITE_RESOURCE_CPU_BINDING_NOT_RUNTIME_INVOCATION'})
                    if event.get('offset_status') == 'KNOWN' and 'access_bytes' in event:
                        field_id = make_id(
                            'FIELD',
                            resource,
                            event['byte_offset'],
                            event['access_bytes']
                        )
                        event['field_id'] = field_id
                        field = catalog.entities.setdefault(field_id, {
                            'id': field_id, 'kind': 'FIELD', 'resource_id': resource,
                            'byte_offset': event['byte_offset'], 'access_bytes': event['access_bytes'],
                            'identity_scope': 'BYTE_RANGE_NOT_SOURCE_MEMBER'})
                        width = event.get('scalar_width')
                        if width and field.get('type_status') != 'CONFLICT':
                            if 'width' in field and field['width'] != width:
                                field.pop('width')
                                field['type_status'] = 'CONFLICT'
                            else:
                                field['width'] = width
                payload = json.dumps(event, ensure_ascii=False)
                destination.write(payload + '\n')
                database.execute('INSERT INTO events VALUES(?,?,?,?,?)', (
                    event.get('access_site_id'), event.get('resource_id'),
                    event.get('function_id'), event['kind'], payload))
                count += 1
    for entity_id, entity in catalog.entities.items():
        database.execute('INSERT INTO entities VALUES(?,?)', (
            entity_id, json.dumps(entity, ensure_ascii=False)))
    database.commit()
    database.close()
    summary = {
        'analysis_run_id': catalog.run_id,
        'index_schema_version': 2,
        'identity_schema_version': 2,
        'execution': execution,
        'revision': revision,
        'config_hash': file_hash(config),
        'input_snapshot': snapshot,
        'input_records': len(records),
        'input_coverage': input_coverage(manifest, records, execution),
        'unique_successful_modules': len(modules),
        'events': count,
        'entities': len(catalog.entities),
        'context_events': 'SEPARATE_BIND_CONTEXTS_STAGE',
        'cross_version_site_matching': 'NOT_IMPLEMENTED',
    }
    if project_event is not None:
        summary['event_projection'] = project_event.__name__
    (output / 'run.json').write_text(json.dumps(summary, ensure_ascii=False, indent=2))
    return summary


def main():
    """从成功扫描清单建立独立索引，绑定源码根、配置与版本身份。"""
    parser = argparse.ArgumentParser()
    parser.add_argument('--manifest', type=Path, required=True)
    parser.add_argument('--output', type=Path, required=True)
    parser.add_argument('--source-root', required=True)
    parser.add_argument('--revision', required=True)
    parser.add_argument('--config', type=Path, required=True)
    args = parser.parse_args()
    print(json.dumps(build_index(args.manifest, args.output, args.source_root,
                                 args.revision, args.config), ensure_ascii=False))


if __name__ == '__main__':
    main()
