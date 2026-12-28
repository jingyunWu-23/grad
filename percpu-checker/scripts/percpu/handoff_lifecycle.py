"""有限 IDR 代次与 e1000e 工作字段交接；逻辑引用与分配身份不由槽位数字代替。"""
from percpu.handoff_model import validate_model
from percpu.ownership_lifecycle import ASSUMPTIONS as OWNER_ASSUMPTIONS, OwnershipState


ASSUMPTIONS = OWNER_ASSUMPTIONS + (
    'complete_idr_field_work_and_skb_reference_events',
    'recorded_idr_lock_and_work_serialization_hold',
    'recorded_handoff_api_outcomes_are_exact',
)


class HandoffState(OwnershipState):
    """表/adapter 也有分配代次；ID 复用和字段换代不能替代旧快照。"""

    extra_allocation_kinds = ('idr', 'adapter')

    def __init__(self, model, work_offset=None):
        """每个 skb 外壳单独记逻辑引用，不把 clone 的共享数据区视为同一外壳。"""
        super().__init__(model)
        self.work_offset = work_offset
        self.references = {}
        self.idr = {}
        self.generations = {}
        self.work = {}

    def allocate(self, event):
        """复用地址/代次检查，再建立新容器或 skb 的局部状态。"""
        token = super().allocate(event)
        if token[0] == 'skb':
            self.references[token] = {event['actor']: 1}
        elif token[0] == 'adapter':
            self.work[token] = dict(value=None, version=0, pending=False, running=None, joined=False, initialization=0, callback=None)
        return token

    def move(self, token, source, destination):
        """交接仅移动已有引用，不隐式增加 refcount，也不复活已释放外壳。"""
        self.live(token, 'skb')
        counts = self.references[token]
        if counts.get(source, 0) < 1:
            raise ValueError('HANDOFF_NO_OWNED_SKB_REFERENCE')
        counts[source] -= 1
        if not counts[source]:
            del counts[source]
        counts[destination] = counts.get(destination, 0) + 1

    def consume(self, actor, token):
        """最后外壳引用才执行 owner 析构；仍有 IDR/工作字段引用时不能提前释放。"""
        self.move(token, actor, '@consume')
        del self.references[token]['@consume']
        if not self.references[token]:
            self.orphan(token)
            self.states[token]['lifecycle'] = 'RELEASED'

    def check_work_identity(self, adapter, work, event):
        """工作成员地址、宿主分配代次和初始化代次必须同时匹配，不能仅靠地址复用。"""
        if work['initialization'] < 1 or type(event.get('adapter_epoch')) is not int or event['adapter_epoch'] != adapter[2]:
            raise ValueError('HANDOFF_WORK_ALLOCATION_EPOCH_NOT_RECORDED_OR_STALE')
        if type(event.get('initialization')) is not int or event['initialization'] != work['initialization']:
            raise ValueError('HANDOFF_WORK_INITIALIZATION_GENERATION_STALE')
        if event.get('work_address') != hex(adapter[1] + self.work_offset):
            raise ValueError('HANDOFF_WORK_MEMBER_ADDRESS_MISMATCH')

    def apply(self, event, index):
        """列出成功交接和完整消费顺序；省略、重排、代次错误与未知分支均拒绝。"""
        actor = event.get('actor')
        if not isinstance(actor, str) or not actor or actor.startswith('@'):
            raise ValueError('HANDOFF_ACTOR_INVALID')
        op = event['op']
        token = None
        if op == 'CLONE_SK':
            original = self.resolve(actor, event['source'])
            skb = self.live(original, 'skb')
            if self.references[original].get(actor, 0) < 1:
                raise ValueError('HANDOFF_CLONE_SOURCE_REFERENCE_REQUIRED')
            core = skb['owner']
            if core is None or not self.live(core, 'sock')['owners'] or event.get('ref_acquired') is not True or event.get('clone_succeeded') is not True:
                raise ValueError('HANDOFF_CLONE_SK_SUCCESS_BRANCH_NOT_PROVEN')
            if sum(self.states[core]['owners'].values()) >= 1024:
                raise ValueError('HANDOFF_SOCKET_REFERENCE_BUDGET')
            # 已审阅函数先取得普通 socket 引用，再分配并初始化新的 skb 外壳。
            key = '@skb/' + event['instance']
            self.states[core]['owners'][key] = self.states[core]['owners'].get(key, 0) + 1
            token = self.allocate(dict(event, kind='skb'))
            self.states[token].update(owner=core, destructor='sock_efree', owner_effect='SOCK_REF', fresh=False,
                                      shared_data_origin_shell=original)
        elif op in ('IDR_INSERT', 'IDR_REMOVE'):
            table = self.resolve(actor, event['table'])
            self.live(table, 'idr')
            number = event['id']
            if type(number) is not int or not 1 <= number < 0x2000:
                raise ValueError('HANDOFF_ID_OUTSIDE_ACK_RANGE')
            slot = table, number
            if op == 'IDR_INSERT':
                generation = event.get('generation')
                if slot in self.idr or type(generation) is not int or generation != self.generations.get(slot, 0) + 1 or len(self.idr) >= 64:
                    raise ValueError('HANDOFF_ID_OCCUPIED_OR_GENERATION_INVALID')
                token = self.resolve(actor, event['object'])
                holder = '@idr/' + repr(slot) + '/' + str(generation)
                self.move(token, actor, holder)
                self.idr[slot] = dict(token=token, generation=generation, holder=holder)
                self.generations[slot] = generation
            else:
                value = self.idr.get(slot)
                expected = event.get('observed_object')
                if value is None:
                    if expected is not None:
                        raise ValueError('HANDOFF_REMOVE_EMPTY_ID')
                    self.bind(actor, event['result'], None, 'IDR_REMOVE_EMPTY', dict(table=table, id=number))
                else:
                    if type(event.get('generation')) is not int or event['generation'] != value['generation'] or expected != self.states[value['token']]['instance']:
                        raise ValueError('HANDOFF_ID_GENERATION_OR_RETURN_NOT_RECORDED')
                    token = value['token']
                    self.move(token, value['holder'], actor)
                    del self.idr[slot]
                    self.bind(actor, event['result'], token, 'IDR_RETURN', dict(table=table, id=number, generation=value['generation']))
        elif op in ('IDR_RELEASE', 'ADAPTER_RELEASE'):
            token = self.resolve(actor, event['object'])
            if op == 'IDR_RELEASE':
                self.live(token, 'idr')
                if any(table == token for table, number in self.idr):
                    raise ValueError('HANDOFF_RELEASE_NONEMPTY_IDR')
            else:
                self.live(token, 'adapter')
                work = self.work[token]
                if work['value'] is not None or work['pending'] or work['running'] is not None or not work['joined']:
                    raise ValueError('HANDOFF_RELEASE_ADAPTER_WITH_UNJOINED_WORK')
            self.states[token]['lifecycle'] = 'RELEASED'
        elif op.startswith('WORK_'):
            adapter = self.resolve(actor, event['adapter'])
            self.live(adapter, 'adapter')
            work = self.work[adapter]
            holder = '@work/' + repr(adapter)
            if op == 'WORK_INIT':
                if self.work_offset is None or work['pending'] or work['running'] is not None or work['value'] is not None:
                    raise ValueError('HANDOFF_WORK_INIT_WITHOUT_LAYOUT_OR_QUIESCENCE')
                if event.get('callback') != 'e1000e_tx_hwtstamp_work' or type(event.get('initialization')) is not int or event['initialization'] != work['initialization'] + 1:
                    raise ValueError('HANDOFF_WORK_INIT_CALLBACK_OR_GENERATION_INVALID')
                if type(event.get('adapter_epoch')) is not int or event['adapter_epoch'] != adapter[2] or event.get('work_address') != hex(adapter[1] + self.work_offset):
                    raise ValueError('HANDOFF_WORK_INIT_MEMBER_OR_EPOCH_MISMATCH')
                work.update(initialization=event['initialization'], callback=event['callback'], joined=False)
            elif op == 'WORK_SAVE':
                if work['value'] is not None:
                    raise ValueError('HANDOFF_WORK_FIELD_NOT_EMPTY')
                token = self.resolve(actor, event['object'])
                self.move(token, actor, holder)
                work.update(value=token, version=work['version'] + 1, joined=False)
            elif op == 'WORK_SCHEDULE':
                self.check_work_identity(adapter, work, event)
                if type(event.get('queued')) is not bool or event['queued'] != (not work['pending']):
                    raise ValueError('HANDOFF_QUEUE_WORK_OUTCOME_NOT_RECORDED')
                work.update(pending=True, joined=False)
            elif op == 'WORK_BEGIN':
                self.check_work_identity(adapter, work, event)
                if event.get('callback') != work['callback']:
                    raise ValueError('HANDOFF_WORK_CALLBACK_NOT_BOUND_TO_INITIALIZATION')
                if not work['pending'] or work['running'] is not None:
                    raise ValueError('HANDOFF_WORK_NOT_PENDING_OR_ALREADY_RUNNING')
                work.update(pending=False, running=actor, joined=False)
            elif op == 'WORK_CANCEL_SYNC':
                self.check_work_identity(adapter, work, event)
                if event.get('completed') is not True or work['running'] is not None:
                    raise ValueError('HANDOFF_CANCEL_DID_NOT_JOIN_RUNNING_WORK')
                work.update(pending=False, joined=True)
            elif op == 'WORK_READ':
                if work['running'] != actor and event.get('after_cancel_sync') is not True:
                    raise ValueError('HANDOFF_WORK_READ_WITHOUT_RUNNING_OR_CANCEL')
                if event.get('after_cancel_sync') and (not work['joined'] or work['running'] is not None or work['pending']):
                    raise ValueError('HANDOFF_CANCEL_NOT_QUIESCENT')
                token = work['value']
                if token is not None:
                    self.live(token, 'skb')
                self.bind(actor, event['result'], token, 'WORK_FIELD_READ', dict(adapter=adapter, version=work['version']))
            elif op == 'WORK_CLEAR':
                if work['running'] != actor and not (work['joined'] and work['running'] is None and not work['pending']):
                    raise ValueError('HANDOFF_CLEAR_WITHOUT_RUNNING_OR_JOIN')
                snapshot = self.values[actor, event['snapshot']]
                if snapshot['role'] != 'WORK_FIELD_READ' or snapshot['source'] != dict(adapter=adapter, version=work['version']) or snapshot['token'] != work['value']:
                    raise ValueError('HANDOFF_WORK_FIELD_CHANGED_AFTER_READ')
                token = work['value']
                if token is not None:
                    self.move(token, holder, actor)
                work.update(value=None, version=work['version'] + 1)
            elif op == 'WORK_END':
                if work['running'] != actor:
                    raise ValueError('HANDOFF_WORK_END_WITHOUT_START')
                work['running'] = None
            else:
                raise ValueError('HANDOFF_WORK_OPERATION_UNSUPPORTED')
        elif op in ('SKB_GET', 'SKB_CONSUME'):
            token = self.resolve(actor, event['object'])
            self.live(token, 'skb')
            if self.references[token].get(actor, 0) < 1:
                raise ValueError('HANDOFF_SKB_REFERENCE_NOT_OWNED')
            if op == 'SKB_GET':
                if sum(self.references[token].values()) >= 1024:
                    raise ValueError('HANDOFF_SKB_REFERENCE_BUDGET')
                self.references[token][actor] += 1
            else:
                self.consume(actor, token)
        else:
            if op == 'SKB_LAST_RELEASE':
                raise ValueError('HANDOFF_USE_COUNTED_CONSUME_NOT_ASSUMED_LAST_RELEASE')
            if op in ('OWNER_R', 'OWNER_W', 'OWNER_SAFE', 'ORPHAN', 'READ_SKB_SK'):
                token = self.resolve(actor, event['object'])
                if self.references[token].get(actor, 0) < 1:
                    raise ValueError('HANDOFF_OWNER_ACCESS_WITHOUT_REFERENCE')
            super().apply(event, index)
            return
        self.trace.append(dict(event_index=index, op=op, actor=actor, token=token))


def _verify_trace(scenario, model, config_hash, state_factory=None, assumptions=ASSUMPTIONS):
    """校验显式记录内的对象、代次、引用和顺序；不把离线样例认证为真实运行采集。"""
    validation = validate_model(model, config_hash)
    if validation['result'] != 'VALIDATED_HANDOFF_CONTRACT':
        return dict(result='Unknown', reason=validation.get('reason'), verdict='Unknown', runtime_instance_proven=False)
    state = None
    try:
        if scenario.get('model_id') != model['model_id'] or type(scenario.get('schema_version')) is not int or scenario['schema_version'] != 1:
            raise ValueError('HANDOFF_TRACE_MODEL_OR_SCHEMA_MISMATCH')
        if any(scenario.get('assumptions', {}).get(name) is not True for name in assumptions):
            raise ValueError('HANDOFF_COMPLETE_CAPTURE_AND_SERIALIZATION_REQUIRED')
        if not isinstance(scenario.get('events'), list) or not 1 <= len(scenario['events']) <= 128:
            raise ValueError('HANDOFF_EVENT_BUDGET')
        if state_factory:
            state = state_factory(model)
        else:
            # 延迟导入让通用 handoff CLI 也接受收据，不形成类定义阶段的循环导入。
            from percpu.idr_receipts import IDRReceiptState
            state = IDRReceiptState(model['owner_model'], work_offset=model['offsets']['checker_adapter_work_offset'])
        for index, event in enumerate(scenario['events']):
            state.apply(event, index)
        if 'required_idr_receipts' in scenario:
            state.verify_idr_receipts(scenario['required_idr_receipts'])
        if not isinstance(scenario.get('released_skb', []), list):
            raise ValueError('HANDOFF_RELEASE_QUERY_INVALID')
        for identity in scenario.get('released_skb', []):
            state_token = state.resolve('check', identity)
            if state_token[0] != 'skb' or state.states[state_token]['lifecycle'] != 'RELEASED':
                raise ValueError('HANDOFF_REQUIRED_RELEASE_NOT_REACHED')
        if validate_model(model, config_hash) != validation:
            raise ValueError('HANDOFF_MODEL_CHANGED_DURING_CHECK')
    except (OSError, ValueError, KeyError, TypeError, AttributeError) as error:
        return dict(result='Unknown', verdict='Unknown', runtime_instance_proven=False, retain_candidate=True,
                    reason=str(error), trace=state.trace if state else [], comparisons=state.comparisons if state else [])
    return dict(result='VERIFIED_LISTED_HANDOFF_TRACE', verdict='Unknown', retain_candidate=True, runtime_instance_proven=False,
                runtime_capture_authenticated=False, comparisons=state.comparisons, trace=state.trace,
                status_bindings=getattr(state, 'status_evidence', []),
                idr_receipt_bindings=getattr(state, 'idr_receipt_bindings', []),
                error_queue_states=getattr(state, 'error_queues', {}),
                container_read_evidence=list(getattr(state, 'container_reads', {}).values()),
                carrier_replacements=getattr(state, 'carrier_replacements', []),
                skb_references=[dict(token=token, owners=counts, lifecycle=state.states[token]['lifecycle']) for token, counts in state.references.items()])


def verify_handoff_trace(scenario, model, config_hash):
    """公开入口始终执行模型、捕获前提和分配代次校验。"""
    return _verify_trace(scenario, model, config_hash)
