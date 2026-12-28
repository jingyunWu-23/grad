"""将静态候选与最小源码行切片转换为离线请求，不补造缺失证据。"""
import hashlib
from pathlib import Path


KINDS = ('resource', 'function', 'field', 'acquire', 'access_event', 'source_location', 'call_path')


def prepare_request(accesses, entities, resource_id, task_type, static_facts):
    """用同一运行和资源的真实访问构造最小离线请求，源码或类型缺失则拒绝。"""
    run = accesses[0]['analysis_run_id']
    catalog = {}
    slices = {}
    source_snapshots = {}
    verified_checksums = set()

    def add(entity_id, kind, **properties):
        """向当前请求目录注册实体，仅赋予本次运行身份。"""
        catalog[entity_id] = dict(kind=kind.upper(), analysis_run_id=run, **properties)

    add(resource_id, 'resource')
    if entities.get(resource_id, {}).get('name'):
        catalog[resource_id]['name'] = entities[resource_id]['name']
    for event in accesses:
        if event['analysis_run_id'] != run or event['resource_id'] != resource_id:
            raise ValueError('mixed run or resource in review request')
        field = event.get('field_id')
        location = event.get('source_location_id')
        pointer = task_type == 'percpu_migration_context_analysis' and 'load ptr,' in event.get('instruction_ir', '')
        width = entities.get(field, {}).get('width')
        if width is None and pointer and event.get('access_bytes') == 8:
            width = 64
        if not field or not location or width is None or not 1 <= width <= 64:
            raise ValueError('source location or scalar field type unavailable')
        entity = entities[location]
        source = Path(entity['directory']) / entity['file']
        if source not in source_snapshots:
            if not source.is_file():
                raise ValueError('source file unavailable: ' + str(source))
            source_bytes = source.read_bytes()
            source_snapshots[source] = source_bytes, source_bytes.decode().splitlines()
        source_bytes, lines = source_snapshots[source]
        checksum = source, entity.get('checksum_kind'), entity.get('checksum')
        if checksum not in verified_checksums:
            if not entity.get('checksum'):
                raise ValueError('source checksum unavailable in IR debug information')
            algorithm = {1:'md5', 2:'sha1', 3:'sha256'}.get(entity['checksum_kind'])
            if not algorithm or hashlib.new(algorithm, source_bytes).hexdigest() != entity['checksum']:
                raise ValueError('source checksum differs from IR debug information: ' + str(source))
            verified_checksums.add(checksum)
        if not 1 <= entity['line'] <= len(lines):
            raise ValueError('source line outside current file')
        code = lines[entity['line'] - 1].strip()
        # 仅扩展已校验文件的局部窗口；获取语句和重试结构不会再被单行切片隐去。
        start = max(1, entity['line'] - 20)
        end = min(len(lines), entity['line'] + 20)
        slices.setdefault(str(source), []).append((start, end, lines))
        add(
            location,
            'source_location',
            file=str(source),
            line=entity['line'],
            source_code=code or '(blank line)'
        )
        add(event['function_id'], 'function')
        if entities.get(event['function_id'], {}).get('name'):
            catalog[event['function_id']]['name'] = entities[event['function_id']]['name']
        paths = [path for path in entities.get(event['function_id'], {}).get('branch_paths', [])
                 if path['module_id'] == event.get('module_id')]
        if paths:
            catalog[event['function_id']]['branch_paths'] = paths
        add(field, 'field', resource_id=resource_id, width=width)
        if pointer:
            catalog[field]['value_kind'] = 'POINTER_ADDRESS'
        if event.get('target_object_kind'):
            catalog[resource_id]['object_kind'] = event['target_object_kind']
        if event.get('acquire_id'):
            add(event['acquire_id'], 'acquire', resource_id=resource_id)
            acquisition = entities.get(event['acquire_id'], {})
            for key in ('cpu_selector', 'identity_scope'):
                if acquisition.get(key):
                    catalog[event['acquire_id']][key] = acquisition[key]
            for key in ('acquire_function', 'acquire_block_index', 'acquire_instruction_index'):
                if key in event:
                    catalog[event['acquire_id']][key] = event[key]
        if event.get('call_path_id'):
            add(event['call_path_id'], 'call_path')
            catalog[event['call_path_id']]['call_sites'] = event.get('call_sites', [])
            if event.get('entry_evidence'):
                catalog[event['call_path_id']]['entry_evidence'] = event['entry_evidence']
        properties = {key: event[key] for key in ('function_id', 'field_id', 'source_location_id')}
        properties.update(resource_id=resource_id, operation=event['operation'].upper(),
                          execution_context=event.get('execution_context', 'UNKNOWN'))
        for key in (
            'acquire_id',
            'call_path_id',
            'cpu_selector',
            'cpu_constant_unsigned',
            'access_execution_id',
            'access_site_id',
            'target_alternatives',
            'cpu_selection_read', 'migration_interval_scope', 'migration_interval',
            'migration_scheduling_sites', 'migration_joint_path_status',
            'migration_joint_path', 'migration_joint_segments', 'actual_cpu_change',
            'irq_state', 'cpu_pinning', 'preempt_min_depth', 'migration_min_depth'
        ):
            if key in event and event[key] is not None:
                properties[key] = event[key]
        if 'stored_constant_unsigned' in event:
            properties['constant_value'] = int(event['stored_constant_unsigned'])
        if 'stored_value_expression' in event:
            properties['value_expression'] = event['stored_value_expression']
        if 'stored_value_paths' in event:
            properties['value_paths'] = event['stored_value_paths']
        add(event['access_event_id'], 'access_event', **properties)
    contexts = []
    for source, ranges in sorted(slices.items()):
        merged = []
        for start, end, lines in sorted(ranges, key=lambda item: item[0]):
            if merged and start <= merged[-1][1] + 1:
                merged[-1][1] = max(merged[-1][1], end)
            else:
                merged.append([start, end])
        for start, end in merged:
            contexts.append(dict(file=source, start_line=start, end_line=end,
                                 sha256=hashlib.sha256(source_snapshots[Path(source)][0]).hexdigest(),
                                 source_code='\n'.join(lines[start - 1:end])))
    static_facts = dict(static_facts)
    if task_type == 'percpu_migration_context_analysis':
        # 只说明列出的同帧 HARDIRQ 路线，不推断所有调用者或远端访问的保护。
        local_irq = all(event.get('execution_context') == 'HARDIRQ' and
                        event.get('acquire_function') == event.get('function') for event in accesses)
        static_facts['listed_path_cpu_continuity'] = 'NON_SCHEDULABLE_HARDIRQ_PATHS_ONLY' if local_irq else 'UNKNOWN'
    return dict(schema_version='1.2.0', analysis_run_id=run, resource_id=resource_id,
                task_type=task_type, entity_catalog=catalog,
                allowed_entities={kind+'_ids': [key for key, value in catalog.items()
                                               if value['kind'] == kind.upper()] for kind in KINDS},
                static_facts=static_facts, source_contexts=contexts, prompt_version='source-window-v2')
