"""经源码审阅的 idle/IRQ 进入根契约；绑定配置、源码及函数 DWARF 校验和。"""
import hashlib
from pathlib import Path
import re

from percpu.identity import make_id
from percpu.replay import digest_file


IDLE_ROOTS = (
    ('kernel/sched/idle.c', 'cpu_startup_entry', ('current->flags |= PF_IDLE;', 'cpuhp_online_idle(state);', 'do_idle();')),
    ('init/main.c', 'rest_init', ('schedule_preempt_disabled();', 'cpu_startup_entry(CPUHP_ONLINE);')),
)
HARDIRQ_ROOTS = (
    ('kernel/softirq.c', 'irq_enter_rcu', ('__irq_enter_raw();', 'account_hardirq_enter(current);')),
)
IRQ_EXIT_ROOTS = (
    ('kernel/softirq.c', 'irq_exit_rcu', ('__irq_exit_rcu();', 'lockdep_hardirq_exit();')),
    ('kernel/softirq.c', 'irq_exit', ('__irq_exit_rcu();', 'ct_irq_exit();', 'lockdep_hardirq_exit();')),
)


def irq_exit_transition(text):
    """核对已审阅退出顺序；这是源绑定阶段契约，不是 TASK/HARDIRQ 分类证明。"""
    normalized = re.sub(r'\s+', '', function_body(text, '__irq_exit_rcu'))
    anchors = ['preempt_count_sub(HARDIRQ_OFFSET);', 'invoke_softirq();', 'tick_irq_exit();']
    positions = [normalized.find(anchor) for anchor in anchors]
    if min(positions) < 0 or positions != sorted(positions):
        raise ValueError('IRQ_EXIT_TRANSITION_REVIEW_ORDER_CHANGED')
    return dict(function='__irq_exit_rcu', body_sha256=hashlib.sha256(normalized.encode()).hexdigest(),
                reviewed_order=anchors, scope='SOURCE_BOUND_IRQ_EXIT_PHASE_NOT_TASK_OR_HARDIRQ')


def function_body(text, name):
    """去掉注释/字面量后匹配完整定义，调用表达式不能冒充定义。"""
    cleaned = re.sub(r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'', ' ', text, flags=re.S)
    definitions = []
    for match in re.finditer(r'\b' + re.escape(name) + r'\s*\(', cleaned):
        depth = 1
        position = match.end()
        while position < len(cleaned) and depth:
            value = cleaned[position]
            if value in ';{}':
                break
            depth += (value == '(') - (value == ')')
            position += 1
        if depth:
            continue
        while position < len(cleaned) and cleaned[position].isspace():
            position += 1
        if position < len(cleaned) and cleaned[position] == '{':
            definitions.append(position + 1)
    if len(definitions) != 1:
        raise ValueError('ENTRY_FUNCTION_DEFINITION_NOT_UNIQUE: ' + name)
    start = definitions[0]
    depth = 1
    for position in range(start, len(cleaned)):
        depth += (cleaned[position] == '{') - (cleaned[position] == '}')
        if depth == 0:
            return cleaned[start:position]
    raise ValueError('ENTRY_FUNCTION_BODY_UNBALANCED')


def create_catalog(source, config, include_irq_exit=False):
    """固定首版目标上的受限根契约；TASK 不代表可迁移，不继承 IRQ/抢占深度。"""
    makefile = (source / 'Makefile').read_text()
    version = tuple(int(re.search(r'^' + key + r'\s*=\s*(\d+)', makefile, re.M)[1]) for key in ('VERSION', 'PATCHLEVEL', 'SUBLEVEL'))
    if version != (7, 2, 6):
        raise ValueError('SOURCE_CONTEXT_KERNEL_VERSION_NOT_REVIEWED')
    configuration = config.read_text().splitlines()
    if 'CONFIG_X86_64=y' not in configuration or 'CONFIG_SMP=y' not in configuration or 'CONFIG_PREEMPT_RT=y' in configuration:
        raise ValueError('SOURCE_CONTEXT_CONFIGURATION_OUTSIDE_REVIEWED_SCOPE')
    roots = []
    specs = IDLE_ROOTS + HARDIRQ_ROOTS + (IRQ_EXIT_ROOTS if include_irq_exit else ())
    for relative, name, anchors in specs:
        path = source / relative
        body = function_body(path.read_text(), name)
        normalized = re.sub(r'\s+', '', body)
        if any(re.sub(r'\s+', '', anchor) not in normalized for anchor in anchors):
            raise ValueError('SOURCE_CONTEXT_REVIEW_ANCHOR_CHANGED: ' + name)
        interrupt = any(name == item[1] for item in HARDIRQ_ROOTS)
        exiting = any(name == item[1] for item in IRQ_EXIT_ROOTS)
        root = dict(source=str(path.resolve()), function=name, context='UNKNOWN' if exiting else 'HARDIRQ' if interrupt else 'TASK',
                          source_sha256=digest_file(path), body_sha256=hashlib.sha256(normalized.encode()).hexdigest(),
                          cpu_affinity='IRQ_EXIT_CURRENT_CPU' if exiting else 'CURRENT_IRQ_CPU' if interrupt else 'KERNEL_IDLE_CPU', evidence_kind='REVIEWED_KERNEL_ROOT_CONTRACT')
        if exiting:
            root['execution_phase'] = 'IRQ_EXIT'
            root['phase_transition'] = irq_exit_transition(path.read_text())
        roots.append(root)
    catalog = dict(schema_version=1, config_hash=digest_file(config), kernel_version=list(version), roots=roots,
                   scope='REVIEWED_ROOTS_WITH_UNKNOWN_IRQ_EXIT_PHASE' if include_irq_exit else 'REVIEWED_IDLE_AND_IRQ_ENTER_ROOTS_ONLY_NOT_ALL_KERNEL_ENTRY_CONTEXTS',
                   irq_exit_phase_model=include_irq_exit,
                   assumptions=['reviewed kernel idle/boot-idle and irq_enter_rcu execution contracts', 'TASK does not imply migration feasibility', 'no inferred entry IRQ/preempt depth'])
    catalog['catalog_id'] = make_id('SOURCE_CONTEXT_CATALOG', catalog)
    return catalog


def catalog_entries(indexed, catalog):
    """函数名、模块源码、配置和 IR 编译时校验和同时吻合才接受入口。"""
    entries = []
    diagnostics = []
    content = {key: value for key, value in catalog.items() if key != 'catalog_id'}
    if catalog.get('schema_version') != 1 or catalog.get('kernel_version') != [7, 2, 6] or catalog.get('catalog_id') != make_id('SOURCE_CONTEXT_CATALOG', content):
        return [], [dict(kind='context_unknown', reason='SOURCE_CONTEXT_CATALOG_INVALID')]
    modules = {event['module_id']: event for event in indexed if event['kind'] == 'module'}
    for root in catalog['roots']:
        try:
            path = Path(root['source'])
            allowed = IDLE_ROOTS + HARDIRQ_ROOTS + (IRQ_EXIT_ROOTS if catalog.get('irq_exit_phase_model') is True else ())
            specs = [(relative, anchors) for relative, name, anchors in allowed if name == root['function'] and path.as_posix().endswith('/' + relative)]
            interrupt = any(root['function'] == item[1] for item in HARDIRQ_ROOTS)
            exiting = any(root['function'] == item[1] for item in IRQ_EXIT_ROOTS)
            expected_context = 'UNKNOWN' if exiting else 'HARDIRQ' if interrupt else 'TASK'
            expected_affinity = 'IRQ_EXIT_CURRENT_CPU' if exiting else 'CURRENT_IRQ_CPU' if interrupt else 'KERNEL_IDLE_CPU'
            if len(specs) != 1 or root.get('context') != expected_context or root.get('cpu_affinity') != expected_affinity or root.get('execution_phase') != ('IRQ_EXIT' if exiting else None):
                raise ValueError('SOURCE_CONTEXT_ROOT_OUTSIDE_REVIEWED_CONTRACT')
            if digest_file(path) != root['source_sha256']:
                raise ValueError('SOURCE_CONTEXT_CATALOG_SOURCE_CHANGED')
            normalized = re.sub(r'\s+', '', function_body(path.read_text(), root['function']))
            if hashlib.sha256(normalized.encode()).hexdigest() != root['body_sha256'] or any(re.sub(r'\s+', '', anchor) not in normalized for anchor in specs[0][1]):
                raise ValueError('SOURCE_CONTEXT_REVIEW_ANCHOR_CHANGED')
            if exiting and root.get('phase_transition') != irq_exit_transition(path.read_text()):
                raise ValueError('IRQ_EXIT_TRANSITION_CONTRACT_CHANGED')
            # 内核可能把 idle.c include 进 build_policy.c；以定义的 DWARF 文件为准。
            matches = [event for event in indexed if event['kind'] == 'function' and event['function'] == root['function'] and
                       (Path(event.get('directory', '')) / event.get('file', '')).resolve() == path.resolve()]
            if len(matches) != 1:
                raise ValueError('SOURCE_CONTEXT_ENTRY_DEFINITION_UNAVAILABLE_OR_AMBIGUOUS')
            function = matches[0]
            if modules[function['module_id']]['config_hash'] != catalog['config_hash']:
                raise ValueError('SOURCE_CONTEXT_CONFIG_MISMATCH')
            algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(function.get('source_checksum_kind'))
            debug_path = Path(function.get('directory', '')) / function.get('file', '')
            if not algorithm or debug_path.resolve() != path.resolve() or hashlib.new(algorithm, path.read_bytes()).hexdigest() != function.get('source_checksum'):
                raise ValueError('SOURCE_CONTEXT_IR_SOURCE_CHECKSUM_MISMATCH_OR_MISSING')
            entry = dict(function_id=function['function_id'], module_id=function['module_id'], context=root['context'],
                                evidence=make_id('SOURCE_CONTEXT_EVIDENCE', catalog['catalog_id'], root), cpu_affinity=root['cpu_affinity'],
                                source_contract=root, source_contract_validated=True)
            if exiting:
                entry['execution_phase'] = 'IRQ_EXIT'
            entries.append(entry)
        except (OSError, ValueError) as error:
            diagnostics.append(dict(kind='context_unknown', reason=str(error), root=root['function']))
    return entries, diagnostics
