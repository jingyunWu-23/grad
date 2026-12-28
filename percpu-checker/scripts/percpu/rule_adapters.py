"""把新来源摘要接入 Q1/Q2 的保守义务，CPU 连续性和分配代次仍独立验证。"""
from collections import defaultdict

from percpu.identity import make_id


def adapt_rules(indexed, graph, slices, max_pairs=256, legacy=()):
    """已存在的候选附加证据，新跨过程链只生成 Unknown，不继承局部保护结论。"""
    if max_pairs <= 0:
        raise ValueError('rule adapter budget must be positive')
    acquisitions = {}
    old_q1 = set()
    for event in indexed:
        if event.get('acquire_id'):
            acquisitions[event['acquire_id']] = event
        if event['kind'] == 'rq1_candidate':
            old_q1.add((event.get('resource_id'), event.get('acquire_id'),
                        event.get('callee_access_site_id', event['access_site_id'])))
    legacy_q2 = {(item['free_id'], item['use_id'], event.get('object_id'))
                 for item in legacy for event in item['events']}
    existing_q2 = []
    by_root = defaultdict(list)
    publications = defaultdict(list)
    for effect in graph['derived_accesses']:
        by_root[effect['kind'], effect['root']].append(effect)
        if effect['operation'] == 'publish' and effect.get('slot_id'):
            publications[effect['slot_id']].append(effect)
    slice_by_root = defaultdict(list)
    for item in slices['slices']:
        slice_by_root[item['root_node_id']].append(item['slice_id'])
    q1 = []
    q2 = []
    pending = []
    evidence = {}
    for effect in graph['derived_accesses']:
        if effect['operation'] not in ('read', 'write', 'rmw', 'cmpxchg'):
            continue
        sources = [effect] if effect['kind'] == 'RESOURCE' else [item for item in publications[effect['root']]
                                                                 if item['kind'] == 'RESOURCE'] if effect['kind'] == 'SLOT' else []
        for source in sources:
            related = [item for item in acquisitions.values() if item.get('resource_id') == source['root'] and
                       item.get('acquire_site_id') in source['evidence_sites']]
            for acquisition in related:
                if acquisition.get('cpu_selector') != 'CURRENT_AT_ACQUIRE':
                    continue
                key = source['root'], acquisition['acquire_id'], effect['access_site_id']
                proof = dict(resource_id=source['root'], acquire_id=acquisition['acquire_id'],
                             acquire_site_id=acquisition['acquire_site_id'], use_site_id=effect['access_site_id'],
                             derived_access_id=effect['derived_access_id'], summary_version=effect['summary_version'],
                             summary_function_id=effect['summary_function_id'],
                             evidence_sites=sorted(set(source['evidence_sites']) | set(effect['evidence_sites'])),
                             slice_ids=sorted(slice_by_root[effect['derived_access_id']]),
                             allocation_generation='NOT_APPLICABLE_STATIC_RESOURCE',
                             cpu_continuity='NOT_PROVEN', instance_relation='NOT_PROVEN',
                             call_instance_status='MAY_EFFECTS_REQUIRE_INVOCATION_WITNESS',
                             origin_alternatives=len(related), slot_relation='MAY_SHARED_VALUE' if effect['kind'] == 'SLOT' else None)
                evidence[make_id('RULE_PROPAGATION_EVIDENCE', proof)] = proof
                if key in old_q1:
                    continue
                identifier = make_id('RQ1_SUMMARY_OBLIGATION', proof)
                if len(q1) >= max_pairs:
                    pending.append(dict(rule='RQ1', candidate_id=identifier, evidence=proof))
                    continue
                q1.append(dict(candidate_id=identifier, static=dict(kind='rq1_summary_candidate',
                               resource_id=source['root'], acquire_id=acquisition['acquire_id'],
                               function_id=effect['function_id'], module_id=effect['module_id'],
                               access_site_id=effect['access_site_id'], byte_offset=effect['byte_offset'],
                               offset_status=effect['offset_status'], operation=effect['operation']),
                               propagation_evidence=proof,
                               validation=dict(result='Unknown', verdict='Unknown', retain_candidate=True,
                                               reason='SUMMARY_MIGRATION_PATH_AND_CPU_EVIDENCE_REQUIRED')))
    for (kind, root), effects in sorted(by_root.items()):
        allocation_ids = [root] if kind == 'ALLOCATION' else sorted({item['root'] for item in publications[root]
                                                                   if item['kind'] == 'ALLOCATION'}) if kind == 'SLOT' else []
        if not allocation_ids:
            continue
        frees = [item for item in effects if item['operation'] == 'free']
        uses = [item for item in effects if item['operation'] in ('read', 'write', 'rmw', 'cmpxchg')]
        seen = set()
        for free in frees:
            for use in uses:
                identity = free['derived_access_id'], use['derived_access_id']
                if identity in seen:
                    continue
                seen.add(identity)
                identifier = make_id('RQ2_SUMMARY_OBLIGATION', root, identity)
                proof = dict(origin_kind=kind, origin_id=root, possible_allocation_ids=allocation_ids,
                             free_site_id=free['access_site_id'], use_site_id=use['access_site_id'],
                             free_evidence_sites=free['evidence_sites'], use_evidence_sites=use['evidence_sites'],
                             summary_versions=sorted({free['summary_version'], use['summary_version']}),
                             slice_ids=sorted(set(slice_by_root[free['derived_access_id']]) | set(slice_by_root[use['derived_access_id']])),
                             instance_relation='NOT_PROVEN', allocation_generation='NOT_PROVEN',
                             release_order='NOT_PROVEN', lifetime_protection='UNKNOWN')
                if kind == 'ALLOCATION' and (free['access_site_id'], use['access_site_id'], root) in legacy_q2:
                    existing_q2.append(proof)
                    continue
                if len(q2) >= max_pairs:
                    pending.append(dict(rule='RQ2', candidate_id=identifier, evidence=proof))
                    continue
                candidate = dict(candidate_id=identifier, scope='SUMMARY_FREE_USE_OBLIGATION',
                                 object_relation='UNKNOWN', events=[], edges=[],
                                 free_id=free['derived_access_id'], use_id=use['derived_access_id'])
                q2.append(dict(candidate=candidate, propagation_evidence=proof,
                               validation=dict(result='Unknown', verdict='Unknown', retain_candidate=True,
                                               reason='SUMMARY_ALLOCATION_EPOCH_AND_RELEASE_ORDER_REQUIRED')))
    return dict(schema_version=1, analysis_run_id=graph['analysis_run_id'],
                q1=q1, q2=q2, existing_candidate_evidence=sorted(evidence.values(), key=lambda item: make_id('RULE_EVIDENCE', item)),
                existing_lifetime_evidence=existing_q2, pending_queue=pending,
                gaps=[dict(reason='RULE_ADAPTER_BUDGET', pending_queue=pending)] if pending else [])
