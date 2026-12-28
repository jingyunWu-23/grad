"""将有界展开中的缺失调用定位到编译数据库，源码匹配只作为待编译候选。"""
from collections import defaultdict
from pathlib import Path
import re

from percpu.lifetime_paths import TraceExpander
from percpu.replay import command_key, digest_file


def missing_calls(indexed):
    """按根入口/实际调用点/被调者去重，避免把路径重复次数误当作调用数量。"""
    records = {}
    for run in sorted({event['analysis_run_id'] for event in indexed if event['kind'] == 'function'}):
        expander = TraceExpander(indexed, run)
        for key in sorted(expander.functions):
            for variant in expander.expand(key, budget=16):
                if variant.get('excluded'):
                    continue
                for step in variant['steps']:
                    if step.get('reason') != 'LIFETIME_CALLEE_DEFINITION_MISSING':
                        continue
                    identity = (run, key, step.get('access_site_id'), step.get('callee'))
                    records[identity] = dict(
                        analysis_run_id=run,
                        function_id=key[0],
                        module_id=key[1],
                        callee=step.get('callee'),
                        callee_id=step.get('callee_id'),
                        access_site_id=step.get('access_site_id'),
                        origin_function_id=step.get('origin_function_id'),
                        call_path=step.get('call_path', []),
                    )
    return list(records.values())


def dependency_plan(indexed, commands, source, limit=4, calls=None):
    """优先补可定位的外部定义；编译后仍必须由展开器核对唯一符号与真实效果。"""
    if limit < 0:
        raise ValueError('dependency source limit must be nonnegative')
    calls = missing_calls(indexed) if calls is None else calls
    grouped = defaultdict(list)
    for call in calls:
        if call['callee']:
            grouped[call['callee']].append(call)
    names = [name for name in grouped if re.fullmatch(r'[A-Za-z_]\w*', name)]
    definitions = defaultdict(list)
    files = defaultdict(list)
    source = source.resolve()
    for command in commands:
        path = Path(command['file'])
        if not path.is_absolute():
            path = Path(command['directory']) / path
        try:
            relative = path.resolve().relative_to(source).as_posix()
        except ValueError:
            continue
        if path.suffix == '.c' and path.is_file():
            files[relative].append(command_key(command))
    if names:
        # 前缀只允许类型/限定词，排除 if(foo(...)) 一类调用；宏/属性复杂定义保持缺口。
        pattern = re.compile(r'(?m)^[ \t]*(?P<prefix>(?:[A-Za-z_]\w*[ \t\n]+|\*[ \t]*)+)'
                             r'(?P<name>' + '|'.join(re.escape(name) for name in sorted(names, key=len, reverse=True)) +
                             r')\s*\([^;{}]*\)\s*\{')
        for relative in sorted(files):
            text = (source / relative).read_text(errors='replace')
            for match in pattern.finditer(text):
                if re.search(r'\bstatic\b', match['prefix']):
                    continue
                definitions[match['name']].append(dict(source=relative, line=text.count('\n', 0, match.start('name')) + 1))
    rows = []
    for name, sites in grouped.items():
        matches = definitions[name]
        sources = sorted({item['source'] for item in matches})
        status = 'LLVM_INTRINSIC_REQUIRES_MODEL' if name.startswith('llvm.') else (
            'UNIQUE_SOURCE_CANDIDATE' if len(sources) == 1 else
            'AMBIGUOUS_SOURCE_CANDIDATE' if sources else 'DEFINITION_NOT_FOUND_IN_COMPILE_DATABASE')
        rows.append(dict(callee=name, status=status, distinct_call_instances=len(sites),
                         root_functions=len({(item['function_id'], item['module_id']) for item in sites}),
                         definitions=matches, evidence=sites[:5]))
    rows.sort(key=lambda row: (-row['distinct_call_instances'], row['callee']))
    selected = []
    selected_names = set()
    for row in rows:
        if row['status'] != 'UNIQUE_SOURCE_CANDIDATE':
            continue
        relative = row['definitions'][0]['source']
        if relative in selected_names or len(selected) >= limit:
            continue
        selected.append(dict(source=relative, source_sha256=digest_file(source / relative), command_ids=sorted(set(files[relative]))))
        selected_names.add(relative)
    return dict(
        scope='DEVELOPMENT_DEPENDENCY_CANDIDATES_NOT_INDEPENDENT_EVALUATION',
        lexical_match_contract='source candidate only; compile and unique LLVM definition required; no effects inferred from name',
        expanded_missing_call_instances=len(calls),
        callees=rows,
        sources=selected,
        limit=limit,
    )
