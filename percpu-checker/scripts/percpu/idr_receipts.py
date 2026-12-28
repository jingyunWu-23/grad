"""离线 IDR 插入收据到移除返回及引用消费；实例绑定只适用于提供的完整记录。"""
from copy import deepcopy

from percpu.handoff_lifecycle import HandoffState


class IDRReceiptState(HandoffState):
    """表分配代次、槽位代次与载荷分配代次分别核对，不能只比较数字 ID。"""

    def __init__(self, *args, **kwargs):
        """收据名字按参与者隔离，移除与消费证据另行保留。"""
        super().__init__(*args, **kwargs)
        self.idr_insert_receipts = {}
        self.idr_receipt_bindings = []

    def receipt_name(self, name):
        """收据必须有显式别名，名字不能复用来覆盖旧代次。"""
        if not isinstance(name, str) or not name.startswith('$') or len(name) < 2:
            raise ValueError('IDR_INSERT_RECEIPT_ALIAS_REQUIRED')
        return name

    def apply(self, event, index):
        """先核对收据和当前实例，再执行已有 IDR 引用移动协议。"""
        actor = event.get('actor')
        op = event['op']
        receipt = None
        key = None
        if op in ('IDR_INSERT', 'IDR_REMOVE') and 'insert_receipt' in event:
            name = self.receipt_name(event['insert_receipt'])
            owner = event.get('receipt_actor', actor)
            if not isinstance(owner, str) or not owner or owner.startswith('@'):
                raise ValueError('IDR_RECEIPT_ACTOR_INVALID')
            key = owner, name
            if op == 'IDR_INSERT':
                if owner != actor or key in self.idr_insert_receipts or len(self.idr_insert_receipts) >= 64:
                    raise ValueError('IDR_RECEIPT_REUSED_OR_BUDGET')
            else:
                receipt = self.idr_insert_receipts[key]
                table = self.resolve(actor, event['table'])
                slot = self.idr.get((table, event['id']))
                if receipt['removed'] or slot is None or receipt['table'] != table or receipt['id'] != event['id'] or receipt['generation'] != slot['generation'] or receipt['payload'] != slot['token']:
                    raise ValueError('IDR_RECEIPT_TABLE_SLOT_OR_PAYLOAD_MISMATCH')
        consume_binding = None
        if op == 'SKB_CONSUME':
            alias = event.get('receipt_return', event.get('object'))
            value = self.values.get((actor, alias))
            position = value.get('source', {}).get('receipt_binding_index') if value else None
            if position is not None:
                consume_binding = self.idr_receipt_bindings[position]
                if consume_binding['consumed'] or self.resolve(actor, event['object']) != consume_binding['payload']:
                    raise ValueError('IDR_RECEIPT_CONSUMPTION_MISMATCH_OR_REPEATED')
            elif 'receipt_return' in event:
                raise ValueError('IDR_RECEIPT_RETURN_ALIAS_REQUIRED')
        super().apply(event, index)
        if op == 'IDR_INSERT' and key is not None:
            table = self.resolve(actor, event['table'])
            slot = self.idr[table, event['id']]
            self.idr_insert_receipts[key] = dict(insert_event=index, table=table, id=event['id'],
                generation=slot['generation'], payload=slot['token'], removed=False, consumed=False)
        elif op == 'IDR_REMOVE' and receipt is not None:
            receipt['removed'] = True
            result = self.values[actor, event['result']]
            if result['role'] != 'IDR_RETURN' or result['token'] != receipt['payload']:
                raise ValueError('IDR_RECEIPT_REMOVED_RESULT_MISMATCH')
            position = len(self.idr_receipt_bindings)
            self.idr_receipt_bindings.append(dict(deepcopy(receipt), remove_event=index, receipt_actor=key[0],
                receipt=key[1], consumed=False, payload_instance_bound_in_supplied_trace=True,
                runtime_instance_proven=False, no_concurrent_clobber_proven=False, final_release_reached=False))
            result['source']['receipt_binding_index'] = position
        if consume_binding is not None:
            consume_binding.update(consumed=True, consume_event=index,
                                   final_release_reached=self.states[consume_binding['payload']]['lifecycle'] == 'RELEASED')
            self.idr_insert_receipts[consume_binding['receipt_actor'], consume_binding['receipt']]['consumed'] = True

    def verify_idr_receipts(self, queries):
        """查询要求插入、匹配移除与返回引用消费均发生，不能遗漏消费却通过终态查询。"""
        if not isinstance(queries, list) or len(queries) > 64:
            raise ValueError('IDR_RECEIPT_QUERY_BUDGET')
        seen = set()
        for query in queries:
            key = query['actor'], self.receipt_name(query['receipt'])
            if key in seen:
                raise ValueError('IDR_RECEIPT_QUERY_DUPLICATED')
            seen.add(key)
            receipt = self.idr_insert_receipts[key]
            if not receipt['removed'] or not receipt['consumed']:
                raise ValueError('IDR_RECEIPT_REMOVE_OR_CONSUME_NOT_REACHED')
