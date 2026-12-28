"""实体身份与运行内事件身份；名称变化由外部映射确认。"""
import hashlib
import json
from pathlib import PurePosixPath


def make_id(kind, *parts):
    """用结构化键生成确定性 ID，避免字符串拼接歧义。"""
    payload = json.dumps(parts, ensure_ascii=False, separators=(',', ':'))
    digest = hashlib.sha256(payload.encode()).hexdigest()
    return f'{kind}_{digest}'


def relative_source(path, source_root):
    """去掉机器路径；源码树外文件保留明确的外部身份。"""
    path = PurePosixPath(path)
    root = PurePosixPath(source_root)
    try:
        return str(path.relative_to(root))
    except ValueError:
        return f'external:{path}' if path.is_absolute() else str(path)


class IdentityCatalog:
    """集中维护运行身份与实体目录，区分跨模块外部符号和文件内私有符号。"""
    def __init__(self, revision, config_hash, ir_hash, source_root):
        """以版本、配置和 IR 摘要建立本次运行的命名空间。"""
        self.run_id = make_id('RUN', revision, config_hash, ir_hash)
        self.source_root = source_root
        self.entities = {}

    def symbol(self, kind, name, linkage, source):
        """外部符号跨模块关联；内部符号按源码文件隔离。"""
        scope = relative_source(source, self.source_root) if linkage == 'local' else 'external'
        entity_id = make_id(kind, scope, name)
        self.entities.setdefault(entity_id, {
            'id': entity_id,
            'kind': kind,
            'name': name,
            'scope': scope,
            'analysis_run_id': self.run_id,
        })
        return entity_id

    def access_site(self, module_hash, function_id, block_index, instruction_index):
        """指令位置仅在给定 IR 与运行身份下精确，不承诺跨版本稳定。"""
        return make_id('SITE', self.run_id, module_hash, function_id,
                       block_index, instruction_index)

    def access_event(self, site_id, entry_id, call_path_id, target_binding=None):
        """路径绑定后按候选目标区分事件，未绑定目标时只作身份占位。"""
        execution = make_id('ACCESS_EXECUTION', self.run_id, site_id, entry_id, call_path_id)
        return make_id('EVENT', execution, target_binding)


def bind_access_identity(event):
    """一次实际执行与互斥的目标绑定分开，避免去重丢来源或虚构多次读取。"""
    execution = make_id('ACCESS_EXECUTION', event['analysis_run_id'], event['access_site_id'],
                        event['entry_id'], event['call_path_id'])
    target = [event.get(key) for key in ('resource_id', 'field_id', 'offset_status', 'byte_offset',
                                       'access_bytes', 'acquire_id', 'cpu_selector',
                                       'cpu_constant_unsigned', 'cpu_operand')]
    event['access_execution_id'] = execution
    event['access_event_id'] = make_id('EVENT', execution, target)
    return event


def merge_access_bindings(events):
    """合并同一目标的重复来源；不同资源/字段/获取实例全部保留。"""
    unique = {}
    executions = {}
    for event in events:
        bind_access_identity(event)
        event_id = event['access_event_id']
        previous = unique.get(event_id)
        if previous is not None:
            rank = lambda value: (
                bool(value.get('sync_context_id')),
                value['context_status'] != 'BOUND_PARAMETER_SUMMARY'
            )
            preferred = dict(event if rank(event) > rank(previous) else previous)
            preferred['origin_summary_ids'] = sorted(set(previous.get('origin_summary_ids', [])) |
                                                     set(event.get('origin_summary_ids', [])) |
                                                     {value['summary_access_id'] for value in (
                                                         previous,
                                                         event
                                                     ) if value.get('summary_access_id')})
            preferred['provenance_alternatives'] = previous.get(
                'provenance_alternatives',
                False
            ) or event.get('provenance_alternatives', False)
            if 'PARTIAL' in (previous.get('provenance_status'), event.get('provenance_status')):
                preferred['provenance_status'] = 'PARTIAL'
            unique[event_id] = preferred
        else:
            unique[event_id] = event
        executions.setdefault(event['access_execution_id'], set()).add(event_id)
    for event in unique.values():
        event['target_alternatives'] = len(executions[event['access_execution_id']]) > 1 or event.get(
            'provenance_alternatives',
            False
        )
    return list(unique.values())
