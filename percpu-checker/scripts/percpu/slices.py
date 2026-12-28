"""按资源图依赖保存双层切片，缺少或漂移的源码映射不能使 IR 证据消失。"""
from collections import defaultdict, deque
import hashlib
from pathlib import Path
import re

from percpu.identity import make_id
from percpu.resource_graph import resource_graph_version
from percpu.json_io import atomic_json
from percpu.replay import digest_file


def source_window(location, source_root, radius=3):
    """只有根目录内且校验和匹配的源码才标为已绑定，其他情形明确留缺口。"""
    if not source_root:
        return None, 'SOURCE_ROOT_UNAVAILABLE'
    root = Path(source_root).resolve()
    path = Path(location.get('directory', '')) / location.get('file', '')
    if not path.is_absolute():
        path = root / path
    path = path.resolve()
    if not path.is_relative_to(root):
        return None, 'SOURCE_OUTSIDE_DECLARED_ROOT'
    try:
        raw = path.read_bytes()
    except OSError:
        return None, 'SOURCE_FILE_UNAVAILABLE'
    algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(location.get('source_checksum_kind'))
    checksum = location.get('source_checksum')
    if checksum and (not algorithm or hashlib.new(algorithm, raw).hexdigest() != checksum):
        return None, 'SOURCE_CHECKSUM_MISMATCH'
    lines = raw.decode('utf-8', errors='replace').splitlines()
    line = location.get('line', 0)
    if not isinstance(line, int) or not 1 <= line <= len(lines):
        return None, 'SOURCE_LINE_UNAVAILABLE'
    start = max(1, line - radius)
    end = min(len(lines), line + radius)
    return dict(file=path.relative_to(root).as_posix(), source_sha256=hashlib.sha256(raw).hexdigest(),
                start_line=start, end_line=end, location_line=line,
                inline_depth=location.get('inline_depth', 0), text='\n'.join(lines[start - 1:end]),
                mapping_status='SOURCE_CHECKSUM_BOUND' if checksum and algorithm else 'SOURCE_NOT_BOUND_TO_IR'), (
                    None if checksum and algorithm else 'SOURCE_CHECKSUM_UNAVAILABLE')


def lexical_macros(window, source_root):
    """保存窗口引用的本文件宏定义，词法关联不冒充预处理后的展开语义。"""
    if not source_root:
        return []
    root = Path(source_root).resolve()
    path = (root / window['file']).resolve()
    if not path.is_relative_to(root):
        return []
    try:
        raw = path.read_bytes()
    except OSError:
        return []
    if hashlib.sha256(raw).hexdigest() != window['source_sha256']:
        return []
    lines = raw.decode('utf-8', errors='replace').splitlines()
    tokens = set(re.findall(r'\b[A-Za-z_]\w*\b', window['text']))
    macros = []
    position = 0
    while position < len(lines):
        match = re.match(r'\s*#\s*define\s+([A-Za-z_]\w*)\b', lines[position])
        end = position
        if match:
            while end + 1 < len(lines) and lines[end].rstrip().endswith('\\'):
                end += 1
            if match[1] in tokens:
                macros.append(dict(name=match[1], file=window['file'], start_line=position + 1,
                                   end_line=end + 1, source_sha256=window['source_sha256'],
                                   text='\n'.join(lines[position:end + 1]),
                                   status='LEXICAL_DEFINITION_NOT_EXPANSION_PROOF'))
        position = end + 1
    return macros


def write_slices(events, run, graph, summaries, output, source_root=None,
                 max_slices=256, max_nodes=256):
    """对观察点反向取依赖，绑定图、摘要版本、源码与 IR，并保存未完成队列。"""
    if min(max_slices, max_nodes) <= 0:
        raise ValueError('slice budgets must be positive')
    if graph['analysis_run_id'] != run['analysis_run_id'] or summaries['analysis_run_id'] != run['analysis_run_id']:
        raise ValueError('slice analysis run mismatch')
    output = Path(output)
    output.mkdir(parents=True, exist_ok=False)
    nodes = {node['id']: node for node in graph['nodes']}
    incoming = defaultdict(list)
    for edge in graph['edges']:
        incoming[edge['target']].append(edge)
    bodies = {(event['function_id'], event['module_id']): event for event in events if event['kind'] == 'function'}
    by_site = defaultdict(list)
    site_bodies = defaultdict(set)
    for event in events:
        if event.get('access_site_id'):
            by_site[event['access_site_id']].append(event)
            if event.get('function_id'):
                site_bodies[event['access_site_id']].add((event['function_id'], event['module_id']))
        if event['kind'] == 'function':
            interface = event.get('pointer_flow', {})
            for group in ('transfers', 'calls', 'returns', 'accesses', 'gaps'):
                for item in interface.get(group, []):
                    if item.get('site'):
                        site = item['site']
                        by_site[site['access_site_id']].append(site)
                        site_bodies[site['access_site_id']].add((event['function_id'], event['module_id']))
    summary_by_version = {summary['summary_version']: summary for summary in summaries['summaries']}
    summary_by_body = {(summary['function_id'], summary['module_id']): summary for summary in summaries['summaries']}
    roots = sorted(node['id'] for node in graph['nodes'] if node['kind'] in ('OBSERVATION', 'SUMMARY_ACCESS'))
    slices = []
    gaps = []
    macro_by_module = {}
    for event in events:
        if event['kind'] == 'macro_expansion_evidence':
            macro_by_module[event['module_id']] = event
            gaps.extend(dict(reason=reason, module_id=event['module_id']) for reason in event['gaps'])
    for module in {event['module_id'] for event in events if event['kind'] == 'module'} - macro_by_module.keys():
        gaps.append(dict(reason='PREPROCESSOR_EXPANSION_NOT_CAPTURED', module_id=module))
    graph_version = resource_graph_version(graph)
    for root in roots[:max_slices]:
        queue = deque([root])
        visited = set()
        selected_edges = {}
        reasons = defaultdict(set)
        reasons[root].add('ROOT_OBSERVATION')
        while queue and len(visited) < max_nodes:
            current = queue.popleft()
            if current in visited:
                continue
            visited.add(current)
            for edge in sorted(incoming[current], key=lambda item: item['id']):
                selected_edges[edge['id']] = edge
                reasons[edge['source']].add(edge['relation'])
                if edge['source'] not in visited:
                    queue.append(edge['source'])
        pending = sorted(set(queue) - visited)
        evidence_sites = set()
        versions = set()
        for identifier in visited:
            node = nodes[identifier]
            if node.get('access_site_id'):
                evidence_sites.add(node['access_site_id'])
            if node.get('summary_version'):
                versions.add(node['summary_version'])
        for edge in selected_edges.values():
            event = edge['evidence']
            if event.get('access_site_id'):
                evidence_sites.add(event['access_site_id'])
            evidence_sites.update(event.get('evidence_sites', []))
            if event.get('summary_version'):
                versions.add(event['summary_version'])
            step_site = event.get('resource_flow_step', {}).get('site', {}).get('access_site_id')
            if step_site:
                evidence_sites.add(step_site)
        functions = set()
        for site in evidence_sites:
            functions.update(site_bodies[site])
        for version in versions:
            summary = summary_by_version.get(version)
            if summary:
                functions.add((summary['function_id'], summary['module_id']))
        for key in functions:
            if key in summary_by_body:
                versions.add(summary_by_body[key]['summary_version'])
        windows = {}
        macros = {}
        expanded_tokens = {}
        slice_gaps = []
        for site in sorted(evidence_sites):
            if any(item.get('inline_chain_truncated') for item in by_site[site]):
                slice_gaps.append(dict(reason='INLINE_CHAIN_TRUNCATED', access_site_id=site))
            mappings = [location for item in by_site[site] for location in item.get('debug_locations', [])]
            if not mappings:
                # 兼容旧索引的单层调试坐标，但缺失校验和仍留为未绑定。
                mappings = [item for item in by_site[site] if item.get('file') and item.get('line')]
            if not mappings:
                slice_gaps.append(dict(reason='SOURCE_MAPPING_UNAVAILABLE', access_site_id=site))
            for location in mappings:
                window, reason = source_window(location, source_root)
                if window:
                    window_id = make_id('SOURCE_WINDOW', window)
                    windows[window_id] = dict(window, source_window_id=window_id)
                    for macro in lexical_macros(window, source_root):
                        macros[make_id('MACRO_EVIDENCE', macro)] = macro
                    modules = {module for _, module in site_bodies[site]}
                    for module in sorted(modules):
                        evidence = macro_by_module.get(module)
                        if not evidence or evidence['status'] != 'BOUND_TO_REPLAY_IR':
                            continue
                        for token in evidence['tokens']:
                            expansion = token['expansion']
                            if expansion['file'] != window['file'] or not window['start_line'] <= expansion['line'] <= window['end_line']:
                                continue
                            identifier = make_id('EXPANDED_TOKEN', module, token, evidence['before_sha256'])
                            if identifier in expanded_tokens:
                                continue
                            if len(expanded_tokens) >= 256:
                                slice_gaps.append(dict(reason='MACRO_EXPANSION_TOKEN_BUDGET', access_site_id=site))
                                break
                            spelling = token['spelling']
                            checksum = evidence['source_sha256'].get(spelling['file'])
                            source_location = dict(spelling, source_checksum_kind=3, source_checksum=checksum)
                            spelled, error = source_window(source_location, source_root)
                            if not spelled or error:
                                slice_gaps.append(dict(reason=error or 'MACRO_SPELLING_SOURCE_UNBOUND', access_site_id=site))
                                continue
                            source_id = make_id('SOURCE_WINDOW', spelled)
                            windows[source_id] = dict(spelled, source_window_id=source_id)
                            expanded_tokens[identifier] = dict(token, expanded_token_id=identifier, module_id=module,
                                                               command_id=evidence['command_id'],
                                                               ir_sha256=evidence['ir_sha256'], spelling_source_window_id=source_id,
                                                               capture_sha256=evidence['before_sha256'])
                if reason:
                    slice_gaps.append(dict(reason=reason, access_site_id=site, location=location))
        if macros and not expanded_tokens:
            slice_gaps.append(dict(reason='MACRO_EXPANSION_NOT_PROVEN', macros=sorted({item['name'] for item in macros.values()})))
        ir = []
        for key in sorted(functions):
            body = bodies.get(key)
            if not body or not body.get('function_ir'):
                slice_gaps.append(dict(reason='FUNCTION_IR_NOT_EXPORTED', function_id=key[0], module_id=key[1]))
                continue
            ir.append(dict(function_id=key[0], module_id=key[1], ir=body['function_ir'],
                           ir_sha256=hashlib.sha256(body['function_ir'].encode()).hexdigest(),
                           inclusion_reason='EVIDENCE_SITE_OR_SUMMARY_DEPENDENCY'))
        if pending:
            slice_gaps.append(dict(reason='SLICE_NODE_BUDGET', pending_nodes=pending))
        slice_id = make_id('SLICE', run['analysis_run_id'], root, graph_version, sorted(versions),
                           sorted(visited), pending, sorted(windows), slice_gaps, sorted(expanded_tokens))
        value = dict(schema_version=1, slice_id=slice_id, analysis_run_id=run['analysis_run_id'],
                     root_node_id=root, resource_graph_version=graph_version,
                     input_index_sha256=graph['input_index_sha256'], summary_versions=sorted(versions),
                     nodes=[dict(nodes[key], inclusion_reasons=sorted(reasons[key])) for key in sorted(visited)],
                     edges=[dict(edge, dependency_status='COMPLETE' if edge['source'] in visited else 'PENDING')
                            for edge in sorted(selected_edges.values(), key=lambda item: item['id'])],
                     source_windows=sorted(windows.values(), key=lambda item: item['source_window_id']),
                     expanded_tokens=sorted(expanded_tokens.values(), key=lambda item: item['expanded_token_id']),
                     macro_evidence=sorted(macros.values(), key=lambda item: (item['file'], item['start_line'])),
                     ir_functions=ir, gaps=slice_gaps, pending_nodes=pending,
                     mapping_status='INCOMPLETE' if slice_gaps else 'SOURCE_IR_BOUND_WITHIN_SCOPE')
        path = output / (slice_id + '.json')
        atomic_json(path, value)
        slices.append(dict(slice_id=slice_id, root_node_id=root, file=path.name,
                           sha256=digest_file(path), summary_versions=sorted(versions),
                           mapping_status=value['mapping_status']))
        gaps.extend(dict(item, slice_id=slice_id) for item in slice_gaps)
    pending_slices = roots[max_slices:]
    if pending_slices:
        gaps.append(dict(reason='SLICE_COUNT_BUDGET', pending_root_nodes=pending_slices))
    index = dict(schema_version=1, analysis_run_id=run['analysis_run_id'],
                 input_index_sha256=graph['input_index_sha256'], resource_graph_version=graph_version,
                 budgets=dict(max_slices=max_slices, max_nodes=max_nodes), slices=slices,
                 pending_root_nodes=pending_slices, gaps=gaps)
    atomic_json(output / 'index.json', index)
    return index
