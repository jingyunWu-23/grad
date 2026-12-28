"""RQ1 静态候选与入口访问对齐；参数摘要的调用点和实际访问点分别保留。"""
import json

from percpu.identity import make_id


def candidate_identity(candidate):
    """一次调用中的不同被调访问不能共用报告/离线响应 ID。"""
    return make_id(
        'RQ1_REVIEW_V2', candidate['analysis_run_id'],
        candidate.get('summary_access_id', candidate['access_site_id']),
        candidate.get('resource_id'), candidate.get('acquire_id'),
        json.dumps(candidate, sort_keys=True),
    )


def candidate_accesses(candidate, bound):
    """同时核对摘要实例、资源及获取链，不用调用点替代被调访问位置。"""
    selected = []
    for event in bound:
        if event.get('resource_id') != candidate.get('resource_id') or event.get('acquire_id') != candidate.get('acquire_id'):
            continue
        if candidate.get('summary_access_id'):
            matches = event.get('summary_access_id') == candidate['summary_access_id']
        else:
            matches = event.get('access_site_id') == candidate['access_site_id']
        if matches and event.get('field_id') == candidate.get('field_id'):
            selected.append(event)
    return selected


def context_evidence(selected):
    """入口证据只覆盖列出的路径，不声称穷尽所有调用者或证明线程可迁移。"""
    known = any(event['execution_context'] in ('TASK', 'HARDIRQ') for event in selected)
    phase_bound = any(event.get('entry_execution_phase') == 'IRQ_EXIT' for event in selected)
    return dict(
        status='BOUND_FOR_LISTED_ENTRY_PATHS' if known else 'BOUND_PHASE_WITH_UNKNOWN_CONTEXT' if phase_bound else 'UNBOUND',
        execution_phases=sorted({event['entry_execution_phase'] for event in selected if event.get('entry_execution_phase')}),
        execution_contexts=sorted({event['execution_context'] for event in selected}),
        paths=[{key: event[key] for key in (
            'entry_id', 'entry_function_id', 'entry_evidence', 'call_path_id',
            'call_sites', 'execution_context', 'access_event_id', 'access_site_id',
            'summary_access_id', 'entry_cpu_affinity',
            'entry_target_status', 'entry_descriptor_callback_status',
            'entry_execution_phase',
        ) if key in event} for event in selected],
        coverage='LISTED_ENTRIES_ONLY_NOT_ALL_KERNEL_CALLERS',
    )
