"""同函数无环 CFG 的可达性/支配证据；分支条件未求解，SAT 仍为候选。"""


def block_may_repeat(function, block):
    """核对完整 CFG 中目标块是否可回到自身；缺图或缺边不冒记为只执行一次。"""
    cfg = function.get('lifetime_cfg', {})
    if cfg.get('status') != 'SUPPORTED_CFG':
        return None
    graph = {item['block_index']: set(item['successors']) for item in cfg['blocks']}
    if block not in graph or any(next_block not in graph for successors in graph.values() for next_block in successors):
        return None
    pending = list(graph[block])
    visited = set()
    while pending:
        current = pending.pop()
        if current == block:
            return True
        if current not in visited:
            visited.add(current)
            pending.extend(graph[current])
    return False


def acyclic_order(function):
    """仅对完整可达无环 CFG 求支配与后继闭包，循环或缺边返回未支持。"""
    cfg = function.get('lifetime_cfg', {})
    if cfg.get('status') != 'SUPPORTED_CFG':
        return None
    graph = {block['block_index']: set(block['successors']) for block in cfg['blocks']}
    entry = cfg['entry_block']
    if entry not in graph or any(next_block not in graph for successors in graph.values() for next_block in successors):
        return None
    reached, pending = set(), [entry]
    while pending:
        block = pending.pop()
        if block not in reached:
            reached.add(block)
            pending.extend(graph[block])
    predecessors = {block: set() for block in reached}
    for block in reached:
        for successor in graph[block]:
            predecessors[successor].add(block)
    indegree = {block: len(predecessors[block]) for block in reached}
    pending = [block for block in reached if not indegree[block]]
    ordered = []
    while pending:
        block = pending.pop()
        ordered.append(block)
        for successor in graph[block]:
            indegree[successor] -= 1
            if not indegree[successor]:
                pending.append(successor)
    if len(ordered) != len(reached):
        return None
    dominators, successors = {}, {}
    for block in ordered:
        parents = predecessors[block]
        dominators[block] = {block} | (set.intersection(*(dominators[parent] for parent in parents)) if parents else set())
    for block in reversed(ordered):
        successors[block] = set(graph[block])
        for successor in graph[block]:
            successors[block].update(successors[successor])
    return dominators, successors


def same_invocation_order(free, use, allocations, order):
    """要求唯一分配支配两次访问，再判定同次调用内的释放使用顺序。"""
    if order is None:
        return None
    dominators, successors = order
    roots = [event for event in allocations if event['kind'] == 'lifetime_allocate' and
             (event['module_id'], event['function_id']) == (free['module_id'], free['function_id'])]
    if len(roots) != 1:
        return None
    root = roots[0]
    for event in (free, use):
        if root['block_index'] not in dominators.get(event['block_index'], set()) or \
                (root['block_index'] == event['block_index'] and root['instruction_index'] >= event['instruction_index']):
            return None
    left, right = free['block_index'], use['block_index']
    if right in successors[left]:
        return 'FREE_BEFORE_USE'
    if left in successors[right]:
        return 'USE_BEFORE_FREE'
    return 'MUTUALLY_EXCLUSIVE_BLOCKS'
