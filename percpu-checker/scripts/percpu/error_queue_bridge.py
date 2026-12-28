"""ACK 成功入错误队列至出队释放的显式桥接，源调用与离线条件分别保留。"""
from copy import deepcopy
import hashlib
from pathlib import Path
import re

from percpu.idr_bridge import BridgeChecker, CONSUMERS
from percpu.queue_bindings import bind_queue_instances, queue_pointer
from percpu.identity import make_id
from percpu.source_contexts import function_body


QUEUE_BODIES = {
    'sock_dequeue_err_skb': ('net/core/skbuff.c', '844594c0a28bf45b31b1707db82d318190a7db6a1d61764671da9f00af202aef'),
    'sock_rmem_free': ('net/core/skbuff.c', '04af0a3cbc4493c126dccbb13f6b7cb19be29bad9886746ca061165a7b4ffbde'),
    'sock_recv_errqueue': ('net/core/sock.c', '4ddf364f0e9001f16bf3facd5391d119ff067a1776016ebf9e8912fb16f6e165'),
}


def queue_contract(model):
    """出队、接收终态与 rmem 析构体固定指纹，避免把入队成功等同引用销毁。"""
    root = Path(model['owner_model']['source'])
    for name, (source, expected) in QUEUE_BODIES.items():
        body = re.sub(r'\s+', '', function_body((root / source).read_text(), name))
        if hashlib.sha256(body.encode()).hexdigest() != expected:
            raise ValueError('ERRQ_BRIDGE_REVIEWED_BODY_CHANGED:' + name)
    return dict(result='VALIDATED_ERROR_QUEUE_HANDOFF_CONTRACT', bodies=QUEUE_BODIES)


class ErrorQueueBridge(BridgeChecker):
    """复用 IDR 插入/跨入口桥接，把消费终点延伸到独立接收入口的出队返回释放。"""

    def queue_layout(self, capture):
        """队列偏移及锁偏移分别来自真实布局观察和两端 CALL 原始常量地址。"""
        evidence = bind_queue_instances(list(self.functions.values()))
        candidate = next(item for item in evidence['conditional_pairs'] if item['candidate_id'] == capture['candidate_id'])
        self.require(candidate['candidate_id'] == make_id('CONDITIONAL_SKB_QUEUE', candidate['producer'], candidate['consumer']), 'ERRQ_BRIDGE_QUEUE_CANDIDATE_CHANGED')
        offsets = []
        locks = []
        for role, name in [('producer', 'sock_queue_err_skb'), ('consumer', 'sock_dequeue_err_skb')]:
            endpoint = candidate[role]
            rebuilt, reason = queue_pointer(endpoint, endpoint['observation'])
            self.require(reason is None and rebuilt == endpoint['address'] and endpoint['function'] == name, 'ERRQ_BRIDGE_QUEUE_LAYOUT_UNBOUND')
            self.require(rebuilt['root']['parameter_index'] == 0 and rebuilt['address_space'] == 0 and rebuilt['layout'][0] == 'sock', 'ERRQ_BRIDGE_QUEUE_ROOT_UNSUPPORTED')
            offsets.append(rebuilt['byte_offset'])
            function = self.functions[endpoint['function_id'], endpoint['module_id']]
            addresses = [argument['raw_address'] for block in function['callback_flow']['blocks'] for step in block['steps']
                         if step['kind'] == 'CALL' and step['target'].get('name') == '_raw_spin_lock_irqsave'
                         for argument in step['pointer_arguments'] if argument['index'] == 0 and 'raw_address' in argument]
            found = {raw['byte_offset'] for raw in addresses if raw['base'] == dict(kind='PARAMETER', index=0)}
            self.require(len(found) == 1, 'ERRQ_BRIDGE_LOCK_ADDRESS_NOT_UNIQUE')
            locks.append(next(iter(found)))
        self.require(offsets[0] == offsets[1] and locks[0] == locks[1] and locks[0] >= offsets[0], 'ERRQ_BRIDGE_ENDPOINT_LAYOUT_MISMATCH')
        return dict(candidate_id=candidate['candidate_id'], queue_offset=offsets[0], lock_offset=locks[0])

    def queue_windows(self, name, core, layout):
        """只对列出的成员变更核对源绑定同锁区间，区间不能覆盖另一个 socket epoch。"""
        windows = self.request['queue_windows']
        self.require(isinstance(windows, list) and 1 <= len(windows) <= 16, 'ERRQ_BRIDGE_WINDOW_BUDGET')
        intervals = []
        for window in windows:
            begin, end = window['begin_event'], window['end_event']
            self.require(type(begin) is int and type(end) is int and 0 <= begin < end < len(self.snapshots), 'ERRQ_BRIDGE_WINDOW_INVALID')
            self.require(window.get('protection_scope') == 'membership' and window.get('observed_lock_held') is True and window['lock_address'] == hex(core[1] + layout['lock_offset']) and core[1] + layout['lock_offset'] < 2 ** 64, 'ERRQ_BRIDGE_LOCK_CAPTURE_MISMATCH')
            for index in range(begin, end + 1):
                self.require(self.object(window['sock'], index, 'sock') == core, 'ERRQ_BRIDGE_WINDOW_OWNER_EPOCH_MISMATCH')
            intervals.append((begin, end, window['actor']))
        ordered = sorted(intervals)
        self.require(all(a[1] <= b[0] for a, b in zip(ordered, ordered[1:])), 'ERRQ_BRIDGE_WINDOWS_OVERLAP')
        covered = []
        for index, event in enumerate(self.scenario['events']):
            if event['op'] in ('ACK_QUEUE', 'ERRQ_DEQUEUE') and event['queue'] == name:
                self.require(sum(begin <= index < end and actor == event['actor'] for begin, end, actor in intervals) == 1, 'ERRQ_BRIDGE_MUTATION_NOT_GUARDED')
                covered.append(index)
        return covered

    def consume_path(self, payload, binding, consumer, remove_call):
        """逐项核对成功容量条件、队列引用、接收条件和最后 rmem/外壳释放。"""
        request = self.request
        self.require('table_owner' in request and request.get('field_captures'), 'ERRQ_BRIDGE_TABLE_OWNER_SOURCE_REQUIRED')
        consume = request['consume']
        callback = self.frames[consume['frame']]
        call = self.step(callback, consume['site'])
        self.require(call['kind'] == 'CALL' and call['target'].get('name') == 'skb_complete_wifi_ack', 'ERRQ_BRIDGE_ACK_CALL_MISMATCH')
        origin_frame, node = self.static_node(callback['id'], self.pointer(call, 0))
        self.require(origin_frame == consumer['id'] and node == remove_call['result'], 'ERRQ_BRIDGE_IDR_RETURN_TO_ACK_UNBOUND')
        queue_event = consume['event']
        self.require(type(queue_event) is int and queue_event == binding.get('queue_event') and callback['at_event'] <= queue_event, 'ERRQ_BRIDGE_QUEUE_EVENT_MISMATCH')
        event = self.scenario['events'][queue_event]
        self.require(event['op'] == 'ACK_QUEUE' and event['actor'] == callback['actor'], 'ERRQ_BRIDGE_QUEUE_ACTOR_MISMATCH')
        outcome = consume.get('api_outcome', {})
        self.require(outcome.get('socket_reference_acquired') is True and type(outcome.get('queue_result')) is int and outcome['queue_result'] == 0, 'ERRQ_BRIDGE_ACK_SUCCESS_OUTCOME_REQUIRED')
        capture = request['queue_capture']
        name = capture['name']
        queued = self.at(queue_event + 1)['error_queues'][name]
        core = self.object(capture['sock'], queue_event, 'sock')
        self.require(queued['sock'] == core and name == event['queue'] and capture['generation'] == queued['generation'] and type(capture['generation']) is int, 'ERRQ_BRIDGE_QUEUE_INSTANCE_MISMATCH')
        layout = self.queue_layout(capture)
        self.require(queued['address'] == core[1] + layout['queue_offset'] < 2 ** 64, 'ERRQ_BRIDGE_QUEUE_ADDRESS_MISMATCH')
        self.require(self.at(queue_event)['skb_owners'][payload] == core and self.at(queue_event + 1)['skb_effects'][payload] == 'RMEM', 'ERRQ_BRIDGE_OWNER_TO_RMEM_NOT_BOUND')
        self.require(any(item['token'] == payload for item in queued['items']), 'ERRQ_BRIDGE_PAYLOAD_NOT_QUEUED')
        dequeue = request['dequeue']
        reader = self.frames[dequeue['frame']]
        self.require(self.function(reader)['function'] == 'sock_recv_errqueue', 'ERRQ_BRIDGE_RECEIVER_CONTRACT_UNSUPPORTED')
        dequeue_call = self.step(reader, dequeue['site'])
        self.require(dequeue_call['kind'] == 'CALL' and dequeue_call['target'].get('name') == 'sock_dequeue_err_skb', 'ERRQ_BRIDGE_DEQUEUE_CALL_MISMATCH')
        self.require(self.captured_parameter(reader['id'], self.pointer(dequeue_call, 0)) == core, 'ERRQ_BRIDGE_READER_SOCKET_MISMATCH')
        index = dequeue['event']
        self.require(type(index) is int and queue_event < index == binding.get('dequeue_event') and reader['at_event'] <= index, 'ERRQ_BRIDGE_DEQUEUE_EVENT_MISMATCH')
        deq_event = self.scenario['events'][index]
        self.require(deq_event['op'] == 'ERRQ_DEQUEUE' and deq_event['actor'] == reader['actor'] and deq_event['queue'] == name, 'ERRQ_BRIDGE_DEQUEUE_INSTANCE_MISMATCH')
        self.require(self.at(index + 1)['references'][payload].get(reader['actor'], 0) > 0 and self.at(index + 1)['skb_owners'][payload] == core, 'ERRQ_BRIDGE_DEQUEUE_REFERENCE_OR_OWNER_MISMATCH')
        conditions = dequeue['call_conditions']
        length, requested = conditions['skb_len'], conditions['requested_len']
        self.require(type(length) is int and type(requested) is int and 0 <= length <= event['truesize'] and 0 <= requested < 2 ** 31, 'ERRQ_BRIDGE_RECEIVE_LENGTH_INVALID')
        self.require(conditions.get('returned_nonnull') is True and conditions.get('copied') == min(length, requested) and type(conditions['copied']) is int and type(conditions.get('msg_trunc')) is bool and conditions['msg_trunc'] == (length > requested), 'ERRQ_BRIDGE_RECEIVE_BRANCH_CAPTURE_MISMATCH')
        error = conditions['copy_result']
        self.require(type(error) is int and -2 ** 31 <= error <= 0 and type(conditions.get('returned_value')) is int and conditions['returned_value'] == (error if error else min(length, requested)), 'ERRQ_BRIDGE_RECEIVE_RETURN_MISMATCH')
        self.require(conditions.get('callbacks_preserve_shell_and_references') is True, 'ERRQ_BRIDGE_RECEIVE_CALLBACK_EFFECT_UNKNOWN')
        release = request['queue_release']
        final_frame = self.frames[release['frame']]
        final_call = self.step(final_frame, release['site'])
        target = final_call.get('target', {}).get('name')
        self.require(final_call['kind'] == 'CALL' and target in CONSUMERS and target != 'skb_complete_wifi_ack', 'ERRQ_BRIDGE_FINAL_RELEASE_CALL_UNSUPPORTED')
        frame_id, argument = self.static_node(final_frame['id'], self.pointer(final_call, CONSUMERS[target]))
        self.require(frame_id == reader['id'] and argument == dequeue_call['result'], 'ERRQ_BRIDGE_DEQUEUE_RETURN_TO_RELEASE_UNBOUND')
        last = request['final_release_event']
        self.require(type(last) is int and index < last == release['event'] == binding['consume_event'] and final_frame['at_event'] <= last and final_frame['actor'] == self.scenario['events'][last]['actor'], 'ERRQ_BRIDGE_LAST_RELEASE_EVENT_MISMATCH')
        before, after = self.at(last), self.at(last + 1)
        self.require(before['skb_effects'][payload] == 'RMEM' and sum(before['references'][payload].values()) == 1 and not after['references'][payload] and after['life'][payload] == 'RELEASED', 'ERRQ_BRIDGE_LAST_REFERENCE_NOT_RELEASED')
        final_queue = self.state.error_queues[name]
        self.require(not final_queue['items'] and not final_queue['rmem'] and final_queue['closed'], 'ERRQ_BRIDGE_TERMINAL_QUEUE_NOT_DRAINED')
        mutations = self.queue_windows(name, core, layout)
        return dict(route='errqueue', consume_api_outcome=consume['api_outcome'], final_release_checked_in_supplied_trace=True,
                    queue_owner=core, queue_layout=layout, queue_mutations_guarded=mutations,
                    queue_protection_scope='MEMBERSHIP_LINEARIZATION_POINTS_ONLY',
                    receive_conditions_checked_in_supplied_capture=deepcopy(conditions),
                    queue_rmem_reclaimed_in_supplied_trace=True)
