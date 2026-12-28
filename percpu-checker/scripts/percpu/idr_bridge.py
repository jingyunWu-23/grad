"""源绑定 IDR 调用与离线实例的显式桥接；捕获、锁区间和释放记录不等于真实采集认证。"""
from copy import deepcopy
import hashlib
from pathlib import Path
import re

from percpu.handoff_model import validate_model
from percpu.handoff_paths import analyze_handoff_paths
from percpu.idr_status import IDRStatusState, verify_status_trace
from percpu.identity import make_id
from percpu.callback_reaching import object_key
from percpu.source_contexts import function_body


CONSUME_BODIES = {
    'skb_complete_wifi_ack': 'abe85fdd66cb27461bfa09098d5e798863aae264de13ebc5f5d722a17caf5591',
    'sock_queue_err_skb': '28178528e7467585c0ed77b87b92868881a2ec81f2f855d3995b85568099f9ad',
}


CONSUMERS = {'skb_complete_wifi_ack': 0, 'sk_skb_reason_drop': 1, 'kfree_skb': 0}


def bridge_catalog(events, model, config_hash, index_sha256, solver):
    """只为重新校验的真实插入观察分配 ID；绑定输入必须对应同一个索引快照。"""
    paths = analyze_handoff_paths(events, model, config_hash, solver)
    observations = []
    for root in paths.get('roots', []):
        for observation in root['observations']:
            observations.append(dict(observation_id=make_id('IDR_INSERT_OBSERVATION', observation), observation=observation))
    return dict(model_validation=paths.get('model_validation'), input_index_sha256=index_sha256,
                observations=observations, runtime_instance_proven=False)


def source_bound(function, model):
    """帧必须来自模型哈希覆盖的源码，并与 IR 调试校验和一致。"""
    root = Path(model['owner_model']['source']).resolve()
    path = Path(function.get('source', '')).resolve()
    try:
        relative = str(path.relative_to(root))
    except ValueError:
        return False
    algorithm = {1: 'md5', 2: 'sha1', 3: 'sha256'}.get(function.get('source_checksum_kind'))
    hashes = dict(model['owner_model'].get('source_hashes', {}), **model['source_hashes'])
    return relative in hashes and bool(algorithm) and hashlib.new(algorithm, path.read_bytes()).hexdigest() == function.get('source_checksum')


def consume_contract(model):
    """固定审阅过的 ACK/错误队列函数体与目标 ENOMEM，成功入队不能按直接释放解释。"""
    try:
        root = Path(model['owner_model']['source'])
        text = (root / 'net/core/skbuff.c').read_text()
        for name, expected in CONSUME_BODIES.items():
            body = re.sub(r'\s+', '', function_body(text, name))
            if hashlib.sha256(body.encode()).hexdigest() != expected:
                raise ValueError('BRIDGE_CONSUME_BODY_CHANGED:' + name)
        errno = (root / 'include/uapi/asm-generic/errno-base.h').read_text()
        if not re.search(r'#define\s+ENOMEM\s+12\b', errno):
            raise ValueError('BRIDGE_CONSUME_ERRNO_CHANGED')
    except (OSError, ValueError, KeyError) as error:
        return dict(result='Unknown', reason=str(error))
    return dict(result='VALIDATED_ACK_QUEUE_ERROR_DROP_CONTRACT', queue_failure_result=-12, bodies=CONSUME_BODIES)


class BridgeChecker:
    """只核对显式捕获的有界关系；源模型校验与捕获真实性不能由内部状态替代。"""

    def __init__(self, events, model, request, observation, source_ids):
        """函数、帧和对象分别建表，禁止按帧外参数号或对象名字直接推断别名。"""
        self.functions = {(event['function_id'], event['module_id']): event for event in events if event.get('kind') == 'function'}
        self.model = model
        self.request = request
        self.observation = observation
        self.source_ids = source_ids
        self.frames = {}
        self.anchors = {}
        self.node_captures = {}
        self.field_bindings = []
        self.argument_edges = []
        self.snapshots = []
        self.scenario = request['scenario']
        self.state = IDRStatusState(model['owner_model'], model['offsets']['checker_adapter_work_offset'], model['status_layout'])

    def require(self, condition, reason):
        """失败即保留 Unknown，不在缺失字段上猜测默认实例。"""
        if not condition:
            raise ValueError(reason)

    def snapshot(self):
        """只保存桥接所需状态，避免每个事件复制整份源模型与历史。"""
        return dict(instances=dict(self.state.instances), life={key: value['lifecycle'] for key, value in self.state.states.items()},
                    references=deepcopy(self.state.references),
                    error_queues=deepcopy(self.state.error_queues), container_reads=deepcopy(self.state.container_reads),
                    skb_effects={key: value.get('owner_effect') for key, value in self.state.states.items() if key[0] == 'skb'},
                    skb_owners={key: value.get('owner') for key, value in self.state.states.items() if key[0] == 'skb'},
                    sock_references={key: sum(value['owners'].values()) for key, value in self.state.states.items() if key[0] == 'sock'})

    def at(self, index):
        """事件边界使用严格整数；布尔值不能冒充事件坐标。"""
        self.require(type(index) is int and 0 <= index < len(self.snapshots), 'BRIDGE_EVENT_BOUNDARY_INVALID')
        return self.snapshots[index]

    def object(self, capture, index, kind=None):
        """同时核对实例名、地址、分配代次和存活，不按地址或名称单独相等。"""
        snapshot = self.at(index)
        token = snapshot['instances'][capture['instance']]
        self.require(type(capture['epoch']) is int and token[2] == capture['epoch'] and
                     isinstance(capture['address'], str) and hex(token[1]) == capture['address'].lower(), 'BRIDGE_OBJECT_ADDRESS_OR_EPOCH_MISMATCH')
        self.require(snapshot['life'][token] == 'LIVE' and (kind is None or token[0] == kind), 'BRIDGE_OBJECT_NOT_LIVE_OR_WRONG_KIND')
        return token

    def function(self, frame):
        """源校验过的函数身份才可参与帧映射。"""
        identity = frame['function_id'], frame['module_id']
        self.require(identity in self.source_ids, 'BRIDGE_FRAME_SOURCE_NOT_BOUND')
        return self.functions[identity]

    def step(self, frame, site):
        """调用位置必须在该函数真实导出的 CFG 中唯一存在。"""
        self.require(type(site['block_index']) is int and type(site['instruction_index']) is int, 'BRIDGE_SITE_COORDINATE_INVALID')
        block = next(block for block in self.function(frame)['callback_flow']['blocks'] if block['index'] == site['block_index'])
        return next(step for step in block['steps'] if step['instruction_index'] == site['instruction_index'])

    def pointer(self, step, index):
        """按真实 API 参数序号读取节点，不把 socket 参数误当 skb。"""
        return next(argument['value'] for argument in step['pointer_arguments'] if argument['index'] == index)

    def static_node(self, frame_id, node):
        """跨直接调用回溯参数，返回实际根帧节点；不猜测未绑定读取或计算地址。"""
        frame = self.frames[frame_id]
        if node.get('kind') == 'PARAMETER':
            self.require(type(node.get('index')) is int and node['index'] in self.function(frame)['callback_flow']['pointer_parameters'], 'BRIDGE_POINTER_PARAMETER_INVALID')
        if node.get('kind') != 'PARAMETER' or 'parent' not in frame:
            return frame_id, node
        parent = self.frames[frame['parent']]
        call = self.step(parent, frame['call_site'])
        actual = self.pointer(call, node['index'])
        self.argument_edges.append(dict(parent=parent['id'], child=frame_id, parameter=node['index'], actual_node=actual))
        return self.static_node(parent['id'], actual)

    def captured_parameter(self, frame_id, node):
        """需要实例的参数必须到达显式入口捕获，不允许为未知 SSA 自动创建实例。"""
        root, origin = self.static_node(frame_id, node)
        if origin.get('kind') == 'PARAMETER':
            return self.anchors[root, origin['index']]
        self.require((root, object_key(origin)) in self.node_captures, 'BRIDGE_PARAMETER_ORIGIN_NOT_CAPTURED')
        return self.node_captures[root, object_key(origin)]

    def prepare(self):
        """重放已通过公开入口验证的完整记录，再核对各入口时刻的对象引用。"""
        self.snapshots.append(self.snapshot())
        for index, event in enumerate(self.scenario['events']):
            self.state.apply(event, index)
            self.snapshots.append(self.snapshot())
        frames = self.request['frames']
        anchors = self.request['entry_captures']
        self.require(isinstance(frames, list) and 1 <= len(frames) <= 16, 'BRIDGE_FRAME_BUDGET')
        self.require(isinstance(anchors, list) and 1 <= len(anchors) <= 16, 'BRIDGE_CAPTURE_BUDGET')
        for frame in frames:
            self.require(isinstance(frame['id'], str) and frame['id'] and frame['id'] not in self.frames, 'BRIDGE_FRAME_ID_INVALID')
            function = self.function(frame)
            self.at(frame['at_event'])
            self.require(isinstance(frame['actor'], str) and frame['actor'], 'BRIDGE_FRAME_ACTOR_INVALID')
            if 'parent' in frame:
                parent = self.frames[frame['parent']]
                call = self.step(parent, frame['call_site'])
                self.require(call['kind'] == 'CALL' and call['target'].get('name') == function['function'] and
                             parent['actor'] == frame['actor'] and parent['at_event'] <= frame['at_event'], 'BRIDGE_PARENT_CALL_MISMATCH')
                choices = [item for item in self.functions.values() if item['function'] == call['target']['name'] and
                           (item['module_id'] == parent['module_id'] if call.get('local_target') or call.get('defined') else item.get('function_linkage') == 'external')]
                self.require(len(choices) == 1 and choices[0]['function_id'] == frame['function_id'], 'BRIDGE_CALLEE_AMBIGUOUS')
            self.frames[frame['id']] = frame
        for anchor in anchors:
            frame = self.frames[anchor['frame']]
            parameter = anchor['parameter_index']
            self.require('parent' not in frame and type(parameter) is int and parameter in self.function(frame)['callback_flow']['pointer_parameters'], 'BRIDGE_ENTRY_PARAMETER_INVALID')
            key = frame['id'], parameter
            self.require(key not in self.anchors, 'BRIDGE_ENTRY_CAPTURE_DUPLICATED')
            token = self.object(anchor['object'], frame['at_event'])
            if token[0] == 'skb':
                self.require(self.at(frame['at_event'])['references'][token].get(frame['actor'], 0) > 0, 'BRIDGE_ENTRY_REFERENCE_NOT_OWNED')
            self.anchors[key] = token
        captures = self.request.get('field_captures', [])
        self.require(isinstance(captures, list) and len(captures) <= 16, 'BRIDGE_FIELD_CAPTURE_BUDGET')
        for capture in captures:
            frame = self.frames[capture['frame']]
            load = self.step(frame, capture['site'])
            self.require(load['kind'] == 'LOAD' and load.get('raw_address') and 'object' in load, 'BRIDGE_FIELD_READ_NOT_ORDINARY_TYPED_LOAD')
            event_index = capture['event']
            self.require(type(event_index) is int and frame['at_event'] <= event_index < len(self.scenario['events']), 'BRIDGE_FIELD_CAPTURE_TIME_INVALID')
            read = self.state.container_reads[event_index]
            owner = self.captured_parameter(frame['id'], load['object'])
            value = self.object(capture['object'], event_index + 1, 'container')
            self.require(owner == read['owner'] and value == read['value'] and frame['actor'] == read['actor'] and load['offset'] == read['offset'], 'BRIDGE_FIELD_WRITE_READ_SOURCE_MISMATCH')
            self.require(self.state.states[owner]['object_type'] == load['object_type'], 'BRIDGE_FIELD_OWNER_TYPE_MISMATCH')
            key = frame['id'], object_key(load['result'])
            self.require(key not in self.node_captures, 'BRIDGE_FIELD_CAPTURE_DUPLICATED')
            self.node_captures[key] = value
            self.field_bindings.append(dict(frame=frame['id'], result_node=load['result'], read=read, value=value))

    def table_owner(self, frame, call, table, begin, end):
        """真实表参数须为已映射 local 加探针偏移；字段快照和 local 生命周期分别核对。"""
        capture = self.request['table_owner']
        raw = next(argument['raw_address'] for argument in call['pointer_arguments'] if argument['index'] == 0)
        owner = self.captured_parameter(frame['id'], raw['base'])
        self.require(raw['byte_offset'] == self.model['offsets']['checker_ack_idr_offset'], 'BRIDGE_TABLE_OWNER_OFFSET_MISMATCH')
        self.require(self.state.states[owner].get('object_type') == 'struct.ieee80211_local' and owner[2] == table[2] and owner[1] + raw['byte_offset'] == table[1], 'BRIDGE_TABLE_OWNER_INSTANCE_MISMATCH')
        for index in range(begin, end + 1):
            self.require(self.object(capture['object'], index, 'container') == owner, 'BRIDGE_TABLE_OWNER_NOT_LIVE')
        root, node = self.static_node(frame['id'], raw['base'])
        origin = next(item for item in self.field_bindings if item['frame'] == root and item['result_node'] == node)
        self.require(origin['read']['event_index'] < frame['at_event'], 'BRIDGE_TABLE_OWNER_READ_AFTER_CALL')
        return dict(owner=owner, field_source=origin, table_offset=raw['byte_offset'],
                    write_to_read_checked_in_supplied_trace=True, runtime_instance_proven=False)

    def serialization(self, table, insert_index, remove_index):
        """核对所列 IDR 变更由同一目标锁的非重叠捕获区间覆盖，不认证未列出并发访问。"""
        guards = self.request['serialization_windows']
        self.require(isinstance(guards, list) and 1 <= len(guards) <= 16, 'BRIDGE_SERIALIZATION_WINDOW_BUDGET')
        delta = self.model['offsets']['checker_ack_lock_offset'] - self.model['offsets']['checker_ack_idr_offset']
        intervals = []
        for guard in guards:
            begin, end = guard['begin_event'], guard['end_event']
            self.require(type(begin) is int and type(end) is int and 0 <= begin < end < len(self.snapshots), 'BRIDGE_GUARD_RANGE_INVALID')
            self.require(guard.get('observed_lock_held') is True and 0 < table[1] + delta < 2 ** (8 * self.model['owner_model']['pointer_bytes']) and guard['lock_address'] == hex(table[1] + delta), 'BRIDGE_GUARD_LOCK_NOT_CAPTURED_OR_WRONG_LAYOUT')
            for boundary in range(begin, end + 1):
                self.require(self.object(guard['table'], boundary, 'idr') == table, 'BRIDGE_GUARD_TABLE_EPOCH_MISMATCH')
            intervals.append((begin, end, guard['actor']))
        ordered = sorted(intervals)
        self.require(all(left[1] <= right[0] for left, right in zip(ordered, ordered[1:])), 'BRIDGE_GUARD_WINDOWS_OVERLAP')
        covered = []
        for index, event in enumerate(self.scenario['events']):
            if event['op'] not in ('IDR_INSERT', 'IDR_REMOVE', 'STATUS_ROUTE_REMOVE'):
                continue
            token = self.at(index)['instances'][event['table']]
            if token == table:
                matches = [window for window in intervals if window[0] <= index < window[1] and window[2] == event['actor']]
                self.require(len(matches) == 1, 'BRIDGE_IDR_MUTATION_NOT_GUARDED')
                covered.append(index)
        self.require(insert_index in covered and remove_index in covered, 'BRIDGE_RECEIPT_EVENTS_NOT_GUARDED')
        return covered

    def consume_path(self, payload, binding, consumer, remove_call):
        """直接释放分支保留原有源契约、owner 和最后引用检查。"""
        request = self.request
        consume = request['consume']
        drop_frame = self.frames[consume['frame']]
        drop = self.step(drop_frame, consume['site'])
        name = drop.get('target', {}).get('name')
        self.require(drop['kind'] == 'CALL' and name in CONSUMERS, 'BRIDGE_CONSUME_API_UNSUPPORTED')
        if name == 'skb_complete_wifi_ack':
            outcome = consume.get('api_outcome', {})
            self.require(outcome.get('socket_reference_acquired') is True, 'BRIDGE_WIFI_ACK_REFERENCE_OUTCOME_NOT_CAPTURED')
            self.require(type(outcome.get('queue_result')) is int and outcome['queue_result'] == -12, 'BRIDGE_WIFI_ACK_QUEUE_ERROR_NOT_CAPTURED')
            before_call = self.at(consume['event'])
            owner = before_call['skb_owners'].get(payload)
            self.require(owner is not None and before_call['life'].get(owner) == 'LIVE' and before_call['sock_references'].get(owner, 0) > 0, 'BRIDGE_WIFI_ACK_OWNER_NOT_PINNED')
        origin_frame, node = self.static_node(drop_frame['id'], self.pointer(drop, CONSUMERS[name]))
        self.require(origin_frame == consumer['id'] and node == remove_call.get('result'), 'BRIDGE_REMOVE_RETURN_TO_CONSUME_NOT_BOUND')
        self.require(consume['event'] == binding['consume_event'] and drop_frame['at_event'] <= consume['event'] and drop_frame['actor'] == self.scenario['events'][consume['event']]['actor'], 'BRIDGE_CONSUME_EVENT_MISMATCH')
        release = request['final_release_event']
        self.require(type(release) is int and release == consume['event'], 'BRIDGE_SEPARATE_FINAL_RELEASE_NOT_SUPPORTED')
        before, after = self.at(release), self.at(release + 1)
        self.require(sum(before['references'][payload].values()) == 1 and not after['references'][payload] and after['life'][payload] == 'RELEASED', 'BRIDGE_FINAL_REFERENCE_RELEASE_NOT_REACHED')
        return dict(consume_api_outcome=deepcopy(consume.get('api_outcome')), final_release_checked_in_supplied_trace=True)

    def run(self):
        """连接真实调用角色、跨入口捕获、收据和最后引用；所有结论限于提供记录。"""
        self.prepare()
        request = self.request
        receipt_key = request['receipt']['actor'], request['receipt']['name']
        receipt = self.state.idr_insert_receipts[receipt_key]
        self.state.verify_idr_receipts([dict(actor=receipt_key[0], receipt=receipt_key[1])])
        binding = next(item for item in self.state.idr_receipt_bindings if (item['receipt_actor'], item['receipt']) == receipt_key)
        insert_index, remove_index = receipt['insert_event'], binding['remove_event']
        insert = request['insert']
        frame = self.frames[insert['frame']]
        self.require('parent' in frame, 'BRIDGE_INSERT_CALLER_FRAME_REQUIRED')
        observation = self.observation
        self.require((frame['function_id'], frame['module_id']) == (observation['function_id'], observation['module_id']), 'BRIDGE_INSERT_FRAME_MISMATCH')
        self.require(frame['actor'] == receipt_key[0] and frame['at_event'] <= insert_index, 'BRIDGE_INSERT_ACTOR_OR_TIME_MISMATCH')
        site = dict(block_index=observation['block_index'], instruction_index=observation['instruction_index'])
        call = self.step(frame, site)
        self.require(call['kind'] == 'CALL' and call['target'].get('name') == 'idr_alloc', 'BRIDGE_INSERT_API_MISMATCH')
        phi = observation.get('selected_phi')
        self.require(observation['result'] == 'SAT' and phi and phi['input_valid'] and phi.get('incoming_call'), 'BRIDGE_INSERT_PHI_OR_PATH_UNAVAILABLE')
        allocation_call = phi['incoming_call']
        self.require(allocation_call['target'].get('name') == 'skb_clone_sk', 'BRIDGE_ALLOCATION_API_UNSUPPORTED')
        allocation_index = insert['allocation_event']
        self.require(type(allocation_index) is int and frame['at_event'] <= allocation_index < insert_index, 'BRIDGE_ALLOCATION_EVENT_ORDER_INVALID')
        allocation = self.scenario['events'][allocation_index]
        self.require(allocation['op'] == 'CLONE_SK' and allocation['actor'] == frame['actor'], 'BRIDGE_ALLOCATION_EVENT_API_MISMATCH')
        source_node = self.pointer(allocation_call, 0)
        original = self.captured_parameter(frame['id'], source_node)
        self.require(self.at(allocation_index)['instances'][allocation['source']] == original, 'BRIDGE_CLONE_SOURCE_INSTANCE_MISMATCH')
        payload = self.object(insert['payload'], allocation_index + 1, 'skb')
        self.require(allocation['instance'] == insert['payload']['instance'] and payload == receipt['payload'], 'BRIDGE_RECEIPT_PAYLOAD_MISMATCH')
        table = self.object(insert['table']['object'], insert_index, 'idr')
        self.require(insert['table']['node'] == self.pointer(call, 0) and table == receipt['table'], 'BRIDGE_INSERT_TABLE_CAPTURE_MISMATCH')
        self.require(type(insert['returned_id']) is int and insert['returned_id'] == receipt['id'], 'BRIDGE_INSERT_RETURN_ID_MISMATCH')
        remove = request['remove']
        consumer = self.frames[remove['frame']]
        remove_call = self.step(consumer, remove['site'])
        self.require(remove_call['kind'] == 'CALL' and remove_call['target'].get('name') == 'idr_remove', 'BRIDGE_REMOVE_API_MISMATCH')
        self.require(consumer['actor'] == self.scenario['events'][remove_index]['actor'] and consumer['at_event'] <= remove_index, 'BRIDGE_REMOVE_ACTOR_OR_TIME_MISMATCH')
        self.require(remove['table']['node'] == self.pointer(remove_call, 0) and self.object(remove['table']['object'], remove_index, 'idr') == table, 'BRIDGE_REMOVE_TABLE_CAPTURE_MISMATCH')
        received = self.captured_parameter(consumer['id'], request['receiver_parameter'])
        source_entry, _ = self.static_node(frame['id'], source_node)
        consumer_entry, _ = self.static_node(consumer['id'], request['receiver_parameter'])
        self.require(received == original and source_entry != consumer_entry and self.frames[consumer_entry]['at_event'] > insert_index, 'BRIDGE_CROSS_ENTRY_OBJECT_MISMATCH')
        self.require(self.at(remove_index)['life'][original] == 'LIVE' and self.at(remove_index)['references'][original].get(consumer['actor'], 0) > 0, 'BRIDGE_RECEIVER_REFERENCE_NOT_LIVE_AT_REMOVE')
        consume_details = self.consume_path(payload, binding, consumer, remove_call)
        guarded = self.serialization(table, insert_index, remove_index)
        owner_details = self.table_owner(frame, call, table, insert_index, remove_index) if 'table_owner' in request else None
        return dict(result='VALIDATED_EXPLICIT_IDR_BRIDGE', verdict='Unknown', retain_candidate=True,
                    original=original, table=table, payload=payload, receipt=deepcopy(receipt),
                    static_insert_site=site, argument_edges=self.argument_edges, source_entry=source_entry, consumer_entry=consumer_entry, source_site_bound=True,
                    cross_entry_mapping_checked_in_supplied_capture=True, table_mapping_is_explicit_capture=True,
                    serialization_checked_for_listed_mutations=guarded, table_owner_binding=owner_details,
                    **consume_details,
                    static_path_gaps=observation['coverage_gaps'], caller_path_feasibility_proven=False,
                    runtime_capture_authenticated=False, runtime_instance_proven=False, no_concurrent_clobber_proven=False)


def verify_idr_bridges(events, model, config_hash, index_sha256, requests, solver):
    """公开入口强制源模型、索引快照和完整离线轨迹验证，再执行显式映射核对。"""
    catalog = bridge_catalog(events, model, config_hash, index_sha256, solver)
    if validate_model(model, config_hash)['result'] != 'VALIDATED_HANDOFF_CONTRACT':
        return dict(result='Unknown', catalog=catalog, results=[])
    if not isinstance(requests, list) or len(requests) > 16:
        raise ValueError('IDR_BRIDGE_REQUEST_BUDGET')
    contract = consume_contract(model)
    observations = {item['observation_id']: item['observation'] for item in catalog['observations']}
    results = []
    for request in requests:
        try:
            if type(request.get('schema_version')) is not int or request['schema_version'] != 1 or request.get('model_id') != model['model_id'] or request.get('input_index_sha256') != index_sha256:
                raise ValueError('BRIDGE_SCHEMA_MODEL_OR_INDEX_MISMATCH')
            if contract['result'] != 'VALIDATED_ACK_QUEUE_ERROR_DROP_CONTRACT':
                raise ValueError(contract.get('reason', 'BRIDGE_CONSUME_CONTRACT_UNAVAILABLE'))
            trace = verify_status_trace(request['scenario'], model, config_hash)
            if trace['result'] != 'VERIFIED_LISTED_HANDOFF_TRACE':
                raise ValueError('BRIDGE_SCENARIO_NOT_VALIDATED:' + trace.get('reason', 'Unknown'))
            if not isinstance(request.get('frames'), list) or not 1 <= len(request['frames']) <= 16:
                raise ValueError('BRIDGE_FRAME_BUDGET')
            frame_ids = {(frame['function_id'], frame['module_id']) for frame in request['frames']}
            functions = [event for event in events if event.get('kind') == 'function' and (event['function_id'], event['module_id']) in frame_ids]
            source_ids = {(function['function_id'], function['module_id']) for function in functions if source_bound(function, model)}
            if request.get('route', 'direct') == 'errqueue':
                from percpu.error_queue_bridge import ErrorQueueBridge, queue_contract
                queue_source_contract = queue_contract(model)
                result = ErrorQueueBridge(events, model, request, observations[request['static_insert_observation']], source_ids).run()
                result['queue_source_contract'] = queue_source_contract
            else:
                if request.get('route', 'direct') != 'direct':
                    raise ValueError('BRIDGE_ROUTE_UNSUPPORTED')
                result = BridgeChecker(events, model, request, observations[request['static_insert_observation']], source_ids).run()
        except (ValueError, KeyError, TypeError, AttributeError, StopIteration, OSError, IndexError) as error:
            result = dict(result='Unknown', reason=str(error) or 'BRIDGE_STATIC_SITE_OR_ARGUMENT_NOT_FOUND', verdict='Unknown', retain_candidate=True,
                          runtime_instance_proven=False, no_concurrent_clobber_proven=False)
        results.append(result)
    return dict(scope='EXPLICIT_SOURCE_CALL_AND_CAPTURED_ALLOCATION_RECEIPT_BRIDGE_NOT_AUTHENTICATED_RUNTIME_PROOF',
                catalog=catalog, consume_contract=contract, results=results, runtime_instance_proven=False)
