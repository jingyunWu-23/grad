"""用校验和绑定的源码字段路径与 DWARF 布局恢复回调 may 槽，不认证动态对象相等。"""
from collections import defaultdict
import hashlib
from pathlib import Path
import re


def recover_source_slots(facts, functions, bodies):
    """只在源文件校验和、变量声明类型与原始 IR 偏移一致时补充字段类型。"""
    types = defaultdict(list)
    for fact in facts:
        if fact['kind'] == 'caller_debug_type' and fact['members']:
            types[fact['ir_sha256'], fact['type']].append(fact['members'])
    cache = {}
    path_pattern = r'[A-Za-z_]\w*(?:(?:\s*->\s*|\s*\.\s*)[A-Za-z_]\w*)+'

    def resolve(expression, fact):
        """声明路径只确定字段类型，实际 SSA 根和偏移仍由扫描器提供。"""
        expression = re.sub(r'ACCESS_PRIVATE\(\s*(\w+)\s*,\s*(\w+)\s*\)', r'\1->\2', expression)
        paths = re.findall(path_pattern, expression)
        node = bodies.get((fact['ir_sha256'], fact.get('function')))
        if node is None:
            return None
        variables = functions[node].get('variable_types', [])
        results = set()
        for path in paths:
            names = re.split(r'\s*->\s*|\s*\.\s*', path)
            matching = [item for item in variables if item['name'] == names[0]]
            scoped = [item for item in matching if item['scope'] == fact.get('lexical_function')]
            choices = {item['type'] for item in scoped or matching}
            for choice in choices:
                owner = choice
                result = None
                for name in names[1:]:
                    members = [member for definition in types[fact['ir_sha256'], owner] for member in definition if member['name'] == name]
                    unique = {(member['byte_offset'], member['target_type'], member['function_pointer']) for member in members}
                    if len(unique) != 1:
                        result = None
                        break
                    offset, target, callback = next(iter(unique))
                    result = (owner, offset) if callback else None
                    owner = target
                if result:
                    results.add(result)
        return next(iter(results)) if len(results) == 1 else None

    recovered = []
    for fact in facts:
        kind = fact['kind']
        if kind not in ('caller_call', 'caller_pointer_store', 'caller_callback_store'):
            continue
        for location in fact.get('debug_locations', []):
            if not location.get('source_checksum') or location['line'] <= 0:
                continue
            path = Path(location.get('directory', '')) / location['file']
            algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(location.get('source_checksum_kind'))
            if not algorithm:
                continue
            key = str(path), algorithm, location['source_checksum']
            if key not in cache:
                try:
                    content = path.read_bytes()
                    cache[key] = content.decode().splitlines() if hashlib.new(algorithm, content).hexdigest() == key[2] else []
                except (OSError, UnicodeError):
                    cache[key] = []
            lines = cache[key]
            if location['line'] > len(lines):
                continue
            text = lines[location['line'] - 1]
            text = re.sub(r'ACCESS_PRIVATE\(\s*(\w+)\s*,\s*(\w+)\s*\)', r'\1->\2', text)
            if kind == 'caller_call' and fact.get('call_kind') == 'INDIRECT' and not fact.get('slot_type'):
                expressions = re.findall('(' + path_pattern + r')\s*\(', text)
                candidate = resolve(' '.join(expressions), fact)
                if candidate and candidate[1] == fact.get('loaded_from', {}).get('byte_offset'):
                    fact.update(slot_type=candidate[0], slot_offset=candidate[1], slot_evidence='SOURCE_DWARF_AND_IR_OFFSET_MAY')
                    recovered.append(dict(kind='CALL', function=fact['function'], source=str(path), line=location['line'],
                                           slot_type=candidate[0], slot_offset=candidate[1]))
            elif kind in ('caller_pointer_store', 'caller_callback_store') and '=' in text:
                left, right = text.split('=', 1)
                candidate = resolve(left, fact)
                if candidate and candidate[1] == fact['stored_to']['byte_offset']:
                    fact.update(slot_type=candidate[0], slot_offset=candidate[1], slot_evidence='SOURCE_DWARF_AND_IR_OFFSET_MAY')
                source = resolve(right, fact)
                views = fact.get('loaded_value_views', [])
                source_matches = source and any(view['type'] == source[0] and view['byte_offset'] == source[1] for view in views)
                if source and (source_matches or source[1] == fact.get('loaded_value_from', {}).get('byte_offset')):
                    fact.update(source_slot_type=source[0], source_slot_offset=source[1])
    return recovered
