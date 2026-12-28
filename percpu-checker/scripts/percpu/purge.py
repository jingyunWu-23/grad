"""将已记录的有界 purge 展为逐项出队/减引用，不能把整个清理循环当成原子操作。"""
from collections import defaultdict
from copy import deepcopy


def expand_purges(scenario, *, ordered):
    """完整观测到的清理项和末尾空队列检查都保留；其他入队会使空检查失败。"""
    events = scenario.get('events', [])
    if not isinstance(events, list) or not any(isinstance(event, dict) and event.get('op') == 'PURGE_RECORDED' for event in events):
        return scenario
    result = deepcopy(scenario)
    expanded = []
    boundaries = {}
    per_thread = defaultdict(list)
    original_sequences = set()
    original_ids = set()
    for index, event in enumerate(events):
        identity = event.get('event_id', f'purge_source_{index}')
        if not isinstance(identity, str) or not identity or identity in original_ids:
            raise ValueError('PURGE_SOURCE_EVENT_ID_INVALID')
        original_ids.add(identity)
        group = []
        if event.get('op') == 'PURGE_RECORDED':
            items = event.get('recorded_items')
            if event.get('items_recorded') is not True or not isinstance(items, list) or len(items) > 16 or any(not isinstance(item, str) or item not in scenario['objects'] for item in items) or len(items) != len(set(items)):
                raise ValueError('PURGE_COMPLETE_UNIQUE_ITEMS_REQUIRED_OR_BUDGET')
            if ordered and event.get('noninterleaved_capture') is not True:
                raise ValueError('PURGE_TOTAL_ORDER_CAPTURE_NOT_SUPPLIED')
            for offset, item in enumerate(items):
                binding = f'$purge/{identity}/{offset}'
                group.append(dict(op='DEQUEUE', actor=event['actor'], queue=event['queue'], result=binding,
                                  expect=item, observed_dequeued_object=item, event_id=f'{identity}/dequeue/{offset}'))
                group.append(dict(op='CONSUME', actor=event['actor'], object=binding,
                                  event_id=f'{identity}/consume/{offset}'))
            group.append(dict(op='DEQUEUE', actor=event['actor'], queue=event['queue'],
                              result=f'$purge/{identity}/empty', expect=None, event_id=f'{identity}/empty'))
        else:
            group.append(deepcopy(event))
        boundaries[identity] = group[0]['event_id'] if 'event_id' in group[0] else identity, group[-1].get('event_id', identity)
        if not ordered:
            thread = event.get('thread')
            sequence = event.get('sequence')
            if not isinstance(thread, str) or not thread or type(sequence) is not int or sequence < 0 or (thread, sequence) in original_sequences:
                raise ValueError('PURGE_THREAD_SEQUENCE_INVALID')
            original_sequences.add((thread, sequence))
            for subindex, primitive in enumerate(group):
                primitive['thread'] = thread
                per_thread[thread].append((sequence, subindex, primitive))
        expanded.extend(group)
    if not ordered:
        for values in per_thread.values():
            for sequence, (_, _, primitive) in enumerate(sorted(values, key=lambda item: item[:2])):
                primitive['sequence'] = sequence
        for relation in result.get('event_order', {}).get('before', []):
            if relation['before'] in boundaries:
                relation['before'] = boundaries[relation['before']][1]
            if relation['after'] in boundaries:
                relation['after'] = boundaries[relation['after']][0]
    result['events'] = expanded
    result['purge_expansion_scope'] = 'RECORDED_ITERATIONS_WITH_FINAL_EMPTY_CHECK_NOT_ATOMIC_LOOP'
    return result
