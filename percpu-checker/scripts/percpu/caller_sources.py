"""定位反向调用扫描输入，展开被编译聚合单元包含的 C 源文件，不把未独立编译误作禁用。"""
from collections import defaultdict
from pathlib import Path
import re
import subprocess

from percpu.replay import command_key, digest_file


def plan_caller_sources(commands, source_root, names, extras=(), limit=128):
    """源码命中只选择待编译输入，引用是否生效最终由当前配置 IR 核实。"""
    if limit <= 0 or not names or any(not re.fullmatch(r'[A-Za-z_]\w*', name) for name in names):
        raise ValueError('invalid caller source plan arguments')
    root = Path(source_root).resolve()
    pattern = r'\b(?:' + '|'.join(re.escape(name) for name in names) + r')\b'
    result = subprocess.run(['rg', '-l', '-g', '*.c', '-g', '*.h', '-g', '*.S', pattern, str(root)], capture_output=True, text=True)
    if result.returncode not in (0, 1):
        raise ValueError('caller source search failed')
    references = {Path(name).resolve() for name in result.stdout.splitlines()}
    dispatch = subprocess.run(['rg', '-l', '-g', '*.c', '--', r'->event_handler\s*\(', str(root / 'arch/x86'),
                               str(root / 'kernel'), str(root / 'drivers')], capture_output=True, text=True)
    if dispatch.returncode not in (0, 1):
        raise ValueError('clockevent dispatcher search failed')
    requested = references | {Path(path).resolve() for path in dispatch.stdout.splitlines()} | {root / name for name in extras}
    owners = defaultdict(set)
    cache = {}

    def fragments(path, active=None):
        """只展开字面的 C 包含；条件是否启用由实际重编译决定。"""
        if path in cache:
            return cache[path]
        active = set() if active is None else active
        if path in active or len(active) >= 32 or not path.is_file():
            return {path}
        text = path.read_text(errors='replace')
        included = {path}
        for name in re.findall(r'^\s*#\s*include\s*"([^"\n]+\.c)"', text, re.M):
            child = (path.parent / name).resolve()
            if child.is_relative_to(root):
                included.update(fragments(child, active | {path}))
        cache[path] = included
        return included

    chosen = {}
    inventory = []
    for command in commands:
        path = (Path(command['directory']) / command['file']).resolve()
        if path.suffix != '.c' or not path.is_relative_to(root) or not path.is_file():
            continue
        included = fragments(path)
        hits = included & requested
        for fragment in included:
            owners[fragment].add(path)
        if hits:
            identifier = command_key(command)
            chosen[identifier] = command
            inventory.append(dict(command_id=identifier, source=path.relative_to(root).as_posix(),
                                  selected_by=sorted(str(hit.relative_to(root)) for hit in hits),
                                  source_sha256=digest_file(path)))
    selected = sorted(chosen)
    records = []
    for path in sorted(references):
        records.append(dict(source=str(path.relative_to(root)), source_sha256=digest_file(path),
                            status='HEADER_REFERENCE' if path.suffix == '.h' else 'COMPILED_OWNER_CANDIDATE' if owners[path] else 'NO_OWNER_IN_SUPPLIED_DATABASE',
                            compiled_owner_candidates=sorted(str(owner.relative_to(root)) for owner in owners[path])))
    return dict(scope='LEXICAL_AND_LITERAL_C_INCLUDE_SELECTION_NOT_CALL_PROOF', source_root=str(root),
        selected_commands=[chosen[key] for key in selected[:limit]], selected_inventory=[row for row in inventory if row['command_id'] in set(selected[:limit])],
        references=records, pending_commands=[chosen[key] for key in selected[limit:]],
        header_boundary='Header references alone do not prove which translation units emit calls; selected IR and explicit gaps remain authoritative',
        global_safety_proven=False)
