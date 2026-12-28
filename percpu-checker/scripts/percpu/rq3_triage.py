"""保留每条 RQ3 证明义务，按请求组和物理源码位置组织人工复核队列。"""
from collections import Counter
import json

from percpu.identity import make_id


def triage_rq3(rows, accesses):
    """源码复核可共享，入口路径、CPU 关系和候选结论不可据此合并。"""
    catalog = {item['access_event_id']: item for item in accesses}
    groups = {}
    packets = {}
    identifiers = set()
    for row in rows:
        identifier = row['candidate_id']
        if identifier in identifiers:
            raise ValueError('RQ3_TRIAGE_DUPLICATE_PAIR_ID')
        identifiers.add(identifier)
        pair = row['static']
        group_id = row.get('request_id', make_id('RQ3_UNGROUPED_PAIR', identifier))
        signature = (pair['resource_id'], pair.get('nesting'))
        group = groups.setdefault(group_id, dict(request_id=group_id, signature=signature,
            pair_ids=[], validation_reasons=Counter(), source_packet_ids=set()))
        if group['signature'] != signature:
            raise ValueError('RQ3_TRIAGE_REQUEST_RESOURCE_OR_NESTING_CONFLICT')
        group['pair_ids'].append(identifier)
        reason = row['validation'].get('reason', row['validation'].get('result', 'Unknown'))
        group['validation_reasons'][reason] += 1
        task = catalog.get(pair['task_event_id'], {})
        irq = catalog.get(pair['irq_event_id'], {})
        # 缺少物理站点时保留执行事件身份，避免把未知站点合并为一个 None。
        task_site = task.get('access_site_id', pair['task_event_id'])
        irq_site = irq.get('access_site_id', pair['irq_event_id'])
        key = json.dumps([pair['resource_id'], task_site, irq_site, pair.get('field_overlap'),
                          pair.get('nesting'), pair.get('cpu_relation')], sort_keys=True, separators=(',', ':'))
        packet_id = make_id('RQ3_SOURCE_REVIEW_PACKET', key)
        packet = packets.setdefault(packet_id, dict(packet_id=packet_id, resource_id=pair['resource_id'],
            task_site=task_site, irq_site=irq_site, field_overlap=pair.get('field_overlap'),
            pair_ids=[], request_ids=set(), validation_reasons=Counter(), proof_obligations_merged=False))
        packet['pair_ids'].append(identifier)
        packet['request_ids'].add(group_id)
        packet['validation_reasons'][reason] += 1
        group['source_packet_ids'].add(packet_id)
    for group in groups.values():
        group['source_packet_ids'] = sorted(group['source_packet_ids'])
        group['validation_reasons'] = dict(group['validation_reasons'])
    for packet in packets.values():
        packet['request_ids'] = sorted(packet['request_ids'])
        packet['validation_reasons'] = dict(packet['validation_reasons'])
    deferred = [group for group in groups.values() if 'RQ3_REVIEW_REQUEST_GROUP_LIMIT' in group['validation_reasons']]
    assert sum(len(item['pair_ids']) for item in packets.values()) == len(rows)
    assert sum(len(item['pair_ids']) for item in groups.values()) == len(rows)
    return dict(pair_records=len(rows), request_groups=len(groups), source_review_packets=len(packets),
        budget_deferred_groups=len(deferred), groups=sorted(groups.values(), key=lambda item: item['request_id']),
        packets=sorted(packets.values(), key=lambda item: (-len(item['pair_ids']), item['packet_id'])),
        verdicts_changed=False, proof_obligations_merged=False, scope='REVIEW_ORGANIZATION_ONLY')
