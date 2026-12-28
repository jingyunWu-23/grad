"""复用冻结源码和 IR 复核 aperfmperf 的局部阶段及写者前缀。"""
import json
from collections import Counter
from pathlib import Path

from percpu.identity import make_id
from percpu.replay import digest_file


REVIEW_PATH = Path(__file__).resolve().parents[2] / 'configs/aperfmperf_static_evidence.json'


def reviewed_sources(source_root, config_sha256, section):
    """源码或目标配置漂移时，撤回固定版本的人工语义审查。"""
    review = json.loads(REVIEW_PATH.read_text())
    if config_sha256 != review['config_sha256'] or not source_root:
        return None
    sources = review[section]
    try:
        if all(digest_file(Path(source_root) / path) == item['sha256'] for path, item in sources.items()):
            return sources, review['aperfmperf_ir_sha256']
    except OSError:
        return None
    return None


def hybrid_capacity_phase(indexed, slots, source_root, config_sha256):
    """从完整槽位普查绑定发布站点，仅在列出的初始化入口契约下推导对象代次。"""
    if not slots:
        return None
    result = dict(verdict='Unknown', global_safety_proven=False, cross_cpu_publication_proven=False,
                  unconditional_generation_proven=False)
    review = reviewed_sources(source_root, config_sha256, 'phase_sources')
    if review is None:
        return dict(result, status='REVIEWED_SOURCE_OR_CONFIG_MISMATCH')
    if len(slots) != 1:
        return dict(result, status='REVIEWED_SLOT_NOT_UNIQUE')
    sources, ir_sha256 = review
    module_id = make_id('MODULE', ir_sha256)
    rows = [row for row in indexed if row.get('slot_global_id') == slots[0]['slot_global_id']
            and row['kind'] in ('resource_slot_read', 'resource_slot_write')]
    expected = {('resource_slot_write', 'arch_enable_hybrid_capacity_scale', 383),
                ('resource_slot_read', 'arch_enable_hybrid_capacity_scale', 388),
                ('resource_slot_read', 'arch_enable_hybrid_capacity_scale', 389),
                ('resource_slot_read', 'arch_set_cpu_capacity', 419),
                ('resource_slot_read', 'arch_set_cpu_capacity', 421),
                ('resource_slot_read', 'arch_scale_cpu_capacity', 431),
                ('resource_slot_read', 'arch_scale_freq_tick', 448)}
    observed = Counter((row['kind'], row['function'], row['line']) for row in rows if row['module_id'] == module_id)
    slot = slots[0]
    if (not slot['complete_in_model'] or not slot['pointee_use_review']['complete_in_model']
            or len(rows) != len(expected) or observed != Counter(expected)):
        return dict(result, status='REVIEWED_SLOT_SITES_OR_LIFETIME_CENSUS_MISMATCH')
    allocation = [origin['root'] for origin in slot['origins'] if origin['kind'] == 'ALLOCATION_SITE']
    if len(allocation) != 1:
        return dict(result, status='REVIEWED_ALLOCATION_SITE_NOT_UNIQUE')
    sites = sorted((dict(function=row['function'], line=row['line'], access_site_id=row['access_site_id'])
                    for row in rows), key=lambda site: site['line'])
    return dict(result, status='CONDITIONAL_HYBRID_CAPACITY_PHASE', sources=sources, module_id=module_id,
        slot_id=slot['slot_id'], allocation_site_id=allocation[0], sites=sites,
        enable_routes=['intel_pstate_init -> intel_pstate_register_driver -> hybrid_init_cpu_capacity_scaling',
                       'store_status -> intel_pstate_update_status -> intel_pstate_register_driver -> hybrid_init_cpu_capacity_scaling'],
        enable_route_lock='intel_pstate_driver_lock',
        source_order=['store allocation return in arch_cpu_scale', 'reject NULL',
                      'initialize capacity and freq_ratio for each possible CPU', 'enable arch_hybrid_cap_scale_key'],
        activation=dict(key='arch_hybrid_cap_scale_key', initially_enabled=False,
                        update_path=['static_key_enable', 'static_key_enable_cpuslocked', 'jump_label_update',
                                     'arch_jump_label_transform_queue / arch_jump_label_transform_apply',
                                     'smp_text_poke_batch_finish for live text'],
                        live_patch_uses_cross_cpu_sync_core=True,
                        key_enabled_release_store_follows_text_update=True,
                        guarded_consumer_uses_patched_branch=True),
        generation=dict(scope='LISTED_ENABLE_ROUTES_AND_EXPLICIT_SLOT_LIFETIME_MODEL',
                        successful_generations_upper_bound=1,
                        conditions=['all enable invocations follow the listed serialized routes',
                                    'key remains enabled after first successful activation',
                                    'use is ordered after successful initialization and observes its publication',
                                    'slot and pointee have no effects outside the explicit model']),
        cpu_selectors=[
            dict(line=388, selector='EXPLICIT', expression='possible-CPU loop index', field='capacity'),
            dict(line=389, selector='EXPLICIT', expression='same possible-CPU loop index', field='freq_ratio'),
            dict(line=419, selector='EXPLICIT', expression='arch_set_cpu_capacity argument cpu', field='capacity'),
            dict(line=421, selector='EXPLICIT', expression='same arch_set_cpu_capacity argument cpu', field='freq_ratio'),
            dict(line=431, selector='EXPLICIT', expression='arch_scale_cpu_capacity argument cpu', field='capacity'),
            dict(line=448, selector='CURRENT_AT_ACQUIRE', expression='CPU at this_cpu_ptr offset load', field='freq_ratio')],
        same_copy_condition='same live allocation generation and equal valid CPU selectors',
        remaining_unknowns=['closed enable caller and external-effect coverage',
                            'cross-CPU visibility from jump-label patching, including readers during activation',
                            'actual CPU equality across independent entries'])


def reviewed_writer_prefix(prefix, source_root, config_sha256, ir_sha256):
    """仅为复核过的五条指令提供正常路径语义，保留两处可启用的 MSR 回调。"""
    review = reviewed_sources(source_root, config_sha256, 'writer_sources')
    if review is None or review[1] != ir_sha256:
        return dict(status='REVIEWED_WRITER_INPUT_MISMATCH')
    expected = {(0, 3): ('INLINE_ASM', '_static_cpu_has', None),
                (1, 0): ('INLINE_ASM', '__rdmsr', None),
                (1, 5): ('INLINE_ASM', 'arch_static_branch', None),
                (2, 0): ('DIRECT', 'native_read_msr', 'do_trace_read_msr'),
                (3, 0): ('INLINE_ASM', '__rdmsr', None),
                (3, 5): ('INLINE_ASM', 'arch_static_branch', None),
                (4, 0): ('DIRECT', 'native_read_msr', 'do_trace_read_msr')}
    observed = {(row['block_index'], row['instruction_index']):
                (row['call_kind'], row.get('lexical_function'), row.get('callee')) for row in prefix}
    if len(prefix) != len(expected) or observed != expected:
        return dict(status='REVIEWED_WRITER_PREFIX_SHAPE_MISMATCH')
    return dict(status='CONDITIONAL_PREFIX_IRQ_PRESERVATION', sources=review[0],
        irq_preserving_normal_path_sites=[list(site) for site, call in expected.items() if call[0] == 'INLINE_ASM'],
        conditional_trace_sites=[list(site) for site, call in expected.items() if call[0] == 'DIRECT'],
        conditions=['normal instruction continuation, including successful MSR reads',
                    'both read_msr tracepoint guards skip dispatch, or dispatched callbacks preserve IRQ and CPU state'],
        all_runtime_paths_proven=False)
