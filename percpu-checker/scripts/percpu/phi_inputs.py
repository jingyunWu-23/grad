"""PHI 重复 CFG 边归一：只折叠同一前驱上完全相同、身份可辨认的输入。"""
import json


def normalize_phi_inputs(entries, predecessor):
    """不按参数号跨帧合并，不用代数猜测等价；冲突与未知空身份仍保持歧义。"""
    selected = [entry for entry in entries if isinstance(entry, dict)
                and type(entry.get('predecessor')) is int and entry['predecessor'] == predecessor]
    unique = []
    seen = set()
    for entry in selected:
        node = entry.get('value', {})
        identifiable = bool(entry.get('expression')) or node.get('kind') in ('PARAMETER', 'NULL', 'FUNCTION', 'UNDEF', 'POISON') or (
            node.get('kind') == 'LOCAL_SSA' and isinstance(node.get('operand'), str) and node['operand'].startswith('%'))
        identity = json.dumps(entry, sort_keys=True) if identifiable else None
        if identity is None or identity not in seen:
            unique.append(entry)
        if identity is not None:
            seen.add(identity)
    return unique, dict(incoming_edges=len(selected), distinct_inputs=len(unique), collapsed_edges=len(selected) - len(unique))
