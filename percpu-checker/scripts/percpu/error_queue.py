"""ACK 错误队列的计数交接、FIFO、rmem 回收与显式 socket 保护；不模拟隐藏关闭清队列。"""


class ErrorQueueEvents:
    """RMEM 计费不是普通 socket 引用，不能用队列计费延长 socket 分配代次。"""

    def __init__(self, *args, **kwargs):
        """队列按显式名字和 socket 分配 token 双重隔离。"""
        super().__init__(*args, **kwargs)
        self.error_queues = {}
        self.error_charges = {}

    def maybe_release_sock(self, token):
        """有未排空队列或未回收 rmem 时，最后 socket 引用需要另外建模的关闭协议。"""
        state = self.live(token, 'sock')
        if not state['owners']:
            if any(queue['sock'] == token and (queue['items'] or queue['rmem']) for queue in self.error_queues.values()):
                raise ValueError('ERRQ_SOCKET_CLOSE_WITHOUT_DRAIN')
        return super().maybe_release_sock(token)

    def orphan(self, token):
        """sock_rmem_free 只退 rmem，不凭空释放普通 socket 引用。"""
        skb = self.live(token, 'skb')
        if skb.get('owner_effect') == 'RMEM':
            if any(any(item['token'] == token for item in queue['items']) for queue in self.error_queues.values()):
                raise ValueError('ERRQ_ORPHAN_WHILE_QUEUED_UNSUPPORTED')
            name, charge = self.error_charges.pop(token)
            queue = self.error_queues[name]
            self.live(queue['sock'], 'sock')
            queue['rmem'] -= charge
            if queue['rmem'] < 0:
                raise ValueError('ERRQ_RMEM_UNDERFLOW')
            skb['owner_effect'] = 'NONE'
        return super().orphan(token)

    def apply(self, event, index):
        """成功入队转移一份已有引用，出队移动回参与者，最后消费才释放外壳。"""
        op = event['op']
        if op not in ('ERRQ_INIT', 'ACK_QUEUE', 'ERRQ_DEQUEUE', 'ERRQ_RELEASE'):
            return super().apply(event, index)
        actor = event['actor']
        name = event['queue']
        if not isinstance(name, str) or not name or name.startswith('@'):
            raise ValueError('ERRQ_NAME_INVALID')
        if self.model.get('pointer_bytes') != 8:
            raise ValueError('ERRQ_TARGET_POINTER_WIDTH_UNSUPPORTED')
        if op == 'ERRQ_INIT':
            core = self.resolve(actor, event['sock'])
            self.live(core, 'sock')
            if len(self.error_queues) >= 16 or name in self.error_queues or any(queue['sock'] == core for queue in self.error_queues.values()):
                raise ValueError('ERRQ_INITIALIZATION_REPEATED_OR_BUDGET')
            if self.states[core]['owners'].get(actor, 0) < 1 or event.get('empty') is not True or type(event.get('rmem_alloc')) is not int or event['rmem_alloc'] != 0 or type(event.get('generation')) is not int or event['generation'] != 1:
                raise ValueError('ERRQ_INITIAL_STATE_OR_SOCKET_PIN_UNKNOWN')
            address = event.get('address')
            if not isinstance(address, str) or not address.startswith('0x') or not 0 < int(address, 16) < 2 ** 64 or int(address, 16) % 8:
                raise ValueError('ERRQ_ADDRESS_INVALID')
            self.error_queues[name] = dict(sock=core, address=int(address, 16), generation=1, items=[], rmem=0, closed=False)
        else:
            queue = self.error_queues[name]
            core = queue['sock']
            self.live(core, 'sock')
            if queue['closed']:
                raise ValueError('ERRQ_ALREADY_RELEASED')
            if op in ('ACK_QUEUE', 'ERRQ_DEQUEUE') and event.get('callbacks_preserve_queue_and_references') is not True:
                raise ValueError('ERRQ_CALLBACK_EFFECT_UNKNOWN')
            if op == 'ACK_QUEUE':
                token = self.resolve(actor, event['object'])
                skb = self.live(token, 'skb')
                if self.resolve(actor, event['sock']) != core or skb['owner'] != core or skb['owner_effect'] != 'SOCK_REF' or self.references[token].get(actor, 0) < 1:
                    raise ValueError('ERRQ_ACK_OWNER_OR_REFERENCE_MISMATCH')
                if event.get('socket_reference_acquired') is not True or type(event.get('queue_result')) is not int or event['queue_result'] != 0:
                    raise ValueError('ERRQ_SUCCESS_BRANCH_NOT_CAPTURED')
                size = event.get('truesize')
                limit = event.get('rcvbuf')
                before = event.get('rmem_before')
                if type(size) is not int or not 1 <= size <= 2 ** 20 or type(limit) is not int or not 1 <= limit < 2 ** 31 or type(before) is not int or before != queue['rmem'] or before + size >= limit or before + size >= 2 ** 31:
                    raise ValueError('ERRQ_CAPACITY_OR_RMEM_CONDITION_NOT_PROVEN')
                if len(queue['items']) >= 16 or token in self.error_charges:
                    raise ValueError('ERRQ_DUPLICATE_OR_QUEUE_BUDGET')
                # 临时普通引用跨越 orphan；队列 rmem 本身不保护 socket 生命周期。
                super().apply(dict(op='SOCK_GET_NOT_ZERO', actor=actor, object=event['sock'], success=True), index)
                self.orphan(token)
                skb.update(owner=core, destructor='sock_rmem_free', owner_effect='RMEM', fresh=False)
                self.error_charges[token] = name, size
                queue['rmem'] += size
                holder = '@errqueue/' + name
                self.move(token, actor, holder)
                value = self.values.get((actor, event['object']), {})
                receipt_index = value.get('source', {}).get('receipt_binding_index')
                queue['items'].append(dict(token=token, holder=holder, receipt_index=receipt_index, enqueue_event=index))
                if receipt_index is not None:
                    self.idr_receipt_bindings[receipt_index].update(queue_event=index, queue=name)
                super().apply(dict(op='SOCK_PUT', actor=actor, object=event['sock']), index)
            elif op == 'ERRQ_DEQUEUE':
                if self.states[core]['owners'].get(actor, 0) < 1 or not queue['items']:
                    raise ValueError('ERRQ_DEQUEUE_WITHOUT_SOCKET_PIN_OR_EMPTY')
                item = queue['items'][0]
                token = item['token']
                if event.get('observed_object') != self.states[token]['instance']:
                    raise ValueError('ERRQ_FIFO_INSTANCE_MISMATCH')
                queue['items'].pop(0)
                self.move(token, item['holder'], actor)
                source = dict(queue=name, enqueue_event=item['enqueue_event'], generation=queue['generation'])
                if item['receipt_index'] is not None:
                    source['receipt_binding_index'] = item['receipt_index']
                    self.idr_receipt_bindings[item['receipt_index']]['dequeue_event'] = index
                self.bind(actor, event['result'], token, 'IDR_RETURN' if item['receipt_index'] is not None else 'ERRQ_RETURN', source)
            else:
                if queue['items'] or queue['rmem'] or self.states[core]['owners'].get(actor, 0) < 1:
                    raise ValueError('ERRQ_RELEASE_WITH_PENDING_OBJECT_OR_NO_PIN')
                queue['closed'] = True
        self.trace.append(dict(event_index=index, op=op, actor=actor, queue=name, sock=core))
