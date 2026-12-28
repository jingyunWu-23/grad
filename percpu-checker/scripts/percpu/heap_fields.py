"""有限新堆对象的身份和字段事件；读取快照和符号别名由有限后端复核。"""
from copy import deepcopy

from percpu.identity import make_id


def heap_identity(pointer):
    """分配点加入口实例标识同一 epoch，调用点展开后的分配位置不合并。"""
    if pointer.get('kind') != 'ALLOCATION' or pointer.get('allocation_family') != 'HEAP':
        raise ValueError('HEAP_OBJECT_IDENTITY_NOT_EXACT')
    invocation = pointer.get('allocation_invocation_id')
    site = pointer.get('access_site_id')
    if not isinstance(invocation, str) or not invocation or not isinstance(site, str) or not site:
        raise ValueError('HEAP_ALLOCATION_INVOCATION_NOT_BOUND')
    return invocation, site


def stamp_allocations(node, invocation):
    """在跨入口传递之前给新对象引用标上来源，已有回调参数来源保持不变。"""
    if isinstance(node, dict):
        if node.get('kind') in ('HANDLE_LOAD', 'POINTER_SELECT'):
            node.setdefault('pointer_invocation_id', invocation)
        if node.get('kind') == 'ALLOCATION' and node.get('allocation_family') == 'HEAP':
            node.setdefault('allocation_invocation_id', invocation)
        for value in node.values():
            stamp_allocations(value, invocation)
    elif isinstance(node, list):
        for value in node:
            stamp_allocations(value, invocation)


def storage_uses(steps):
    """字段读写本身也访问容器，不能只检查取出的 payload 是否已释放。"""
    expanded = []
    for original in steps:
        step = deepcopy(original)
        if step['kind'] in ('HEAP_SLOT_LOAD', 'HEAP_SLOT_STORE'):
            access = dict(step)
            access.update(
                kind='USE',
                operation='read' if step['kind'] == 'HEAP_SLOT_LOAD' else 'write',
                storage_access=True,
                memory_bytes=8,
                access_site_id=make_id('HEAP_STORAGE_USE', step['access_site_id']),
            )
            expanded.append(access)
        expanded.append(step)
    return expanded
