"""IDR 返回 ID 在原 skb 中的发布/读取，以及槽位复用、位域覆盖和分配代次核对。"""
from copy import deepcopy
from pathlib import Path

from percpu.handoff_lifecycle import ASSUMPTIONS as HANDOFF_ASSUMPTIONS, _verify_trace
from percpu.idr_receipts import IDRReceiptState
from percpu.container_fields import ContainerFields
from percpu.error_queue import ErrorQueueEvents
from percpu.handoff_model import static_evidence


ASSUMPTIONS = HANDOFF_ASSUMPTIONS + ('complete_status_id_publication_and_bitfield_updates', 'recorded_skb_share_check_outcome_and_reference_counts')


class IDRStatusState(ErrorQueueEvents, ContainerFields, IDRReceiptState):
    """原 skb 携带 ID，IDR 持有 clone；二者不是同一分配外壳。"""

    def __init__(self, owner, work_offset, layout):
        """位域布局来自实际目标探针；尚未初始化的控制字段保持未知。"""
        super().__init__(owner, work_offset=work_offset)
        self.layout = layout
        self.receipts = {}
        self.status = {}
        self.reads = {}
        self.status_evidence = []
        self.carrier_replacements = []

    def packet(self, actor, name):
        """发布、读取和路由都要求当前参与者持有该外壳的真实逻辑引用。"""
        token = self.resolve(actor, name)
        self.live(token, 'skb')
        if self.references[token].get(actor, 0) < 1:
            raise ValueError('STATUS_PACKET_REFERENCE_NOT_OWNED')
        return token

    def word(self, value):
        """不截断输入，不把负数或布尔值冒充目标 32 位存储字。"""
        if type(value) is not int or not 0 <= value < 2 ** 32:
            raise ValueError('STATUS_WORD_OUTSIDE_TARGET_WIDTH')
        return value

    def apply(self, event, index):
        """先建立插入收据，再发布状态字；恢复相同数字也不能恢复已丢失的来源。"""
        op = event['op']
        actor = event.get('actor')
        if not isinstance(actor, str) or not actor or actor.startswith('@'):
            raise ValueError('STATUS_ACTOR_INVALID')
        if op == 'IDR_INSERT':
            super().apply(event, index)
            if 'result' in event:
                name = event['result']
                if not isinstance(name, str) or not name.startswith('$'):
                    raise ValueError('STATUS_INSERT_RECEIPT_ALIAS_REQUIRED')
                table = self.resolve(actor, event['table'])
                slot = self.idr[table, event['id']]
                self.receipts[actor, name] = dict(table=table, id=event['id'], generation=slot['generation'], payload=slot['token'])
                if 'insert_receipt' in event:
                    self.receipts[actor, name].update(insert_receipt=event['insert_receipt'], receipt_actor=event.get('receipt_actor', actor))
            return
        if op == 'STATUS_REPLACE':
            original = self.packet(actor, event['object'])
            count = sum(self.references[original].values())
            shared = count > 1
            if type(event.get('shared')) is not bool or event['shared'] != shared:
                raise ValueError('STATUS_SHARE_CHECK_REFERENCE_BRANCH_MISMATCH')
            if shared:
                if type(event.get('clone_succeeded')) is not bool:
                    raise ValueError('STATUS_REPLACEMENT_OUTCOME_NOT_RECORDED')
                token = None
                if event['clone_succeeded']:
                    token = self.allocate(dict(event, kind='skb'))
                    self.states[token].update(fresh=False, shared_data_origin_shell=original)
                    # 普通 clone 复制控制区而不复制 owner；两个状态字此后独立更新。
                    if original in self.status:
                        self.status[token] = deepcopy(self.status[original])
                # share_check 成功与失败都消费调用者旧引用；失败返回 NULL，清理仍需显式事件。
                self.consume(actor, original)
            else:
                token = original
            self.bind(actor, event['result'], token, 'STATUS_CARRIER_REPLACEMENT',
                      dict(original=original, shared=shared, source_api='skb_share_check'))
            self.carrier_replacements.append(dict(event_index=index, original=original, carrier=token,
                                                  original_references_after=sum(self.references[original].values()),
                                                  shared_branch=shared, replacement_succeeded=token is not None, identity_checked_in_supplied_trace=True,
                                                  runtime_instance_proven=False))
            self.trace.append(dict(event_index=index, op=op, actor=actor, token=token))
            return
        if not op.startswith('STATUS_'):
            super().apply(event, index)
            return
        token = self.packet(actor, event['object'])
        mask = self.layout['id_mask'] | self.layout['idr_mask']
        current = self.status.setdefault(token, dict(word=None, version=0, receipt=None))
        if op == 'STATUS_PUBLISH':
            receipt = self.receipts[actor, event['receipt']]
            word = self.word(event['word'])
            number = (word & self.layout['id_mask']) >> self.layout['id_shift']
            if number != receipt['id'] or word & self.layout['idr_mask'] != self.layout['idr_mask']:
                raise ValueError('STATUS_PUBLISHED_ID_OR_FLAG_MISMATCH')
            table = receipt['table']
            self.live(table, 'idr')
            slot = self.idr.get((table, number))
            if slot is None or slot['generation'] != receipt['generation'] or slot['token'] != receipt['payload']:
                raise ValueError('STATUS_RECEIPT_NOT_CURRENT_IDR_SLOT')
            current.update(word=word, version=current['version'] + 1, receipt=deepcopy(receipt))
        elif op == 'STATUS_WORD_WRITE':
            word = self.word(event['word'])
            changed = current['word'] is None or (current['word'] ^ word) & mask
            current['word'] = word
            if changed:
                current.update(version=current['version'] + 1, receipt=None)
        elif op == 'STATUS_INVALIDATE':
            current.update(word=None, version=current['version'] + 1, receipt=None)
        elif op == 'STATUS_TRANSFER':
            destination = event['to_actor']
            if not isinstance(destination, str) or not destination or destination.startswith('@'):
                raise ValueError('STATUS_TRANSFER_ACTOR_INVALID')
            self.move(token, actor, destination)
        elif op == 'STATUS_READ':
            if current['word'] is None:
                raise ValueError('STATUS_UNINITIALIZED_OR_UNKNOWN_WORD')
            name = event['result']
            if not isinstance(name, str) or not name.startswith('$'):
                raise ValueError('STATUS_READ_ALIAS_REQUIRED')
            self.reads[actor, name] = dict(packet=token, word=current['word'], version=current['version'], receipt=deepcopy(current['receipt']))
        elif op == 'STATUS_ROUTE_REMOVE':
            read = self.reads[actor, event['snapshot']]
            receipt = read['receipt']
            if read['packet'] != token or read['version'] != current['version'] or receipt is None or receipt != current['receipt']:
                raise ValueError('STATUS_DESCRIPTOR_OVERWRITTEN_OR_UNBOUND')
            if event.get('idr_branch_taken') is not True or read['word'] & self.layout['idr_mask'] != self.layout['idr_mask']:
                raise ValueError('STATUS_IDR_BRANCH_NOT_RECORDED')
            table = self.resolve(actor, event['table'])
            if table != receipt['table']:
                raise ValueError('STATUS_TABLE_ALLOCATION_EPOCH_MISMATCH')
            slot = self.idr.get((table, receipt['id']))
            if slot is None or slot['generation'] != receipt['generation'] or slot['token'] != receipt['payload']:
                raise ValueError('STATUS_ID_SLOT_REUSED_OR_REMOVED_BEFORE_CONSUMPTION')
            removal = dict(op='IDR_REMOVE', actor=actor, table=event['table'], id=receipt['id'],
                           generation=receipt['generation'], observed_object=event['observed_object'], result=event['result'])
            # 收据随状态发布/读取传播，消费者不能替换插入别名或收据参与者。
            for key in ('insert_receipt', 'receipt_actor'):
                if key in event and event[key] != receipt.get(key):
                    raise ValueError('STATUS_INSERT_RECEIPT_ROUTE_MISMATCH')
                if key in receipt:
                    removal[key] = receipt[key]
            super().apply(removal, index)
            self.status_evidence.append(dict(event_index=index, carrier=token, clone=receipt['payload'], table=table,
                                             id=receipt['id'], generation=receipt['generation'], field_version=read['version'],
                                             identity_checked_in_supplied_trace=True, runtime_instance_proven=False))
        else:
            raise ValueError('STATUS_OPERATION_UNSUPPORTED')
        self.trace.append(dict(event_index=index, op=op, actor=actor, token=token))


def verify_status_trace(scenario, model, config_hash):
    """公开源绑定校验仍要求完整捕获及位域更新前提，不认证真实内核运行记录。"""
    result = _verify_trace(scenario, model, config_hash,
                           state_factory=lambda value: IDRStatusState(value['owner_model'], value['offsets']['checker_adapter_work_offset'], value['status_layout']),
                           assumptions=ASSUMPTIONS)
    if result['result'] == 'VERIFIED_LISTED_HANDOFF_TRACE' and any(event['op'] in ('ACK_QUEUE', 'ERRQ_INIT', 'ERRQ_DEQUEUE', 'ERRQ_RELEASE') for event in scenario['events']):
        try:
            # 队列状态也可独立从 status CLI 使用，不能只在显式桥接时核对新增源语义。
            from percpu.idr_bridge import consume_contract
            from percpu.error_queue_bridge import queue_contract
            contract = consume_contract(model)
            if contract['result'] != 'VALIDATED_ACK_QUEUE_ERROR_DROP_CONTRACT':
                raise ValueError(contract.get('reason', 'ERRQ_ACK_CONTRACT_UNAVAILABLE'))
            result['error_queue_source_contract'] = queue_contract(model)
        except (OSError, ValueError, KeyError) as error:
            return dict(result='Unknown', reason=str(error), verdict='Unknown', retain_candidate=True, runtime_instance_proven=False)
    return result


def status_evidence(events, model, config_hash):
    """导出源绑定整数读改写及调用/PHI 快照，状态字地址相同不等于接收对象相同。"""
    reviewed = static_evidence(events, model, config_hash)
    if reviewed.get('model_validation', {}).get('result') != 'VALIDATED_HANDOFF_CONTRACT':
        return dict(result='Unknown', model_validation=reviewed.get('model_validation'), records=[])
    visible = {(item['function_id'], item['module_id']) for item in reviewed['records']}
    records = []
    sources = []
    offset = model['status_layout']['skb_word_offset']
    source = Path(model['owner_model']['source'])
    files = {(source / name).resolve() for name in ('net/mac80211/tx.c', 'net/mac80211/status.c')}
    for function in events:
        if function.get('kind') != 'function' or (function['function_id'], function['module_id']) not in visible:
            continue
        if Path(function.get('source', '')).resolve() not in files:
            continue
        flow = function.get('callback_flow', {})
        for source in flow.get('integer_sources', []):
            if source.get('target', {}).get('name') in ('idr_alloc', 'ieee80211_store_ack_skb') or source['kind'] == 'PHI_SNAPSHOT':
                sources.append(dict(function=function['function'], function_id=function['function_id'], module_id=function['module_id'], source=source))
        for block in flow.get('blocks', []):
            for memory in block.get('integer_memory', []):
                if not memory['ordinary'] or memory['width'] != 32 or memory.get('raw_address', {}).get('byte_offset') != offset:
                    continue
                records.append(dict(function=function['function'], function_id=function['function_id'], module_id=function['module_id'],
                                    block_index=block['index'], memory=memory, result='Unknown',
                                    required=['SAME_SKB_RECEIVER_ALLOCATION_EPOCH', 'STATUS_BIT_MASK_AND_CALL_RESULT_REACHING',
                                              'PATH_FEASIBILITY_AND_NO_RELEVANT_OVERWRITE']))
    return dict(scope='RAW_STATUS_WORD_AND_INTEGER_SOURCE_OBSERVATIONS_NOT_AUTOMATIC_IDR_BINDING', result='Unknown',
                model_validation=reviewed['model_validation'], layout=model['status_layout'], records=records, integer_sources=sources)
