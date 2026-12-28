"""有限容器指针写入/读取记录，为真实 LOAD 的字段来源提供显式离线证据。"""
from copy import deepcopy


class ContainerFields:
    """字段快照与容器分配代次隔离，覆盖失效不回写已经读取的 SSA 快照。"""

    extra_allocation_kinds = ('idr', 'adapter', 'container')

    def __init__(self, *args, **kwargs):
        """每个容器单独保存字段、版本和读取事件。"""
        super().__init__(*args, **kwargs)
        self.container_fields = {}
        self.container_reads = {}

    def allocate(self, event):
        """容器类型来自捕获，之后必须与真实 typed LOAD 逐项一致。"""
        token = super().allocate(event)
        if event['kind'] == 'container':
            name = event.get('object_type')
            if not isinstance(name, str) or not name.startswith('struct.'):
                raise ValueError('CONTAINER_TYPE_CAPTURE_REQUIRED')
            self.states[token]['object_type'] = name
            self.container_fields[token] = dict(slots={}, version=0)
        return token

    def apply(self, event, index):
        """只接受显式普通指针字段操作，未知效应必须通过失效事件表达。"""
        op = event['op']
        if not op.startswith('CONTAINER_'):
            return super().apply(event, index)
        actor = event['actor']
        token = self.resolve(actor, event['object'])
        self.live(token, 'container')
        field = self.container_fields[token]
        offset = event.get('offset')
        if op not in ('CONTAINER_INVALIDATE', 'CONTAINER_RELEASE') and (type(offset) is not int or offset < 0 or offset > 2 ** 20 or offset % self.model['pointer_bytes']):
            raise ValueError('CONTAINER_FIELD_OFFSET_INVALID')
        if op == 'CONTAINER_WRITE':
            value = self.resolve(actor, event['value'])
            self.live(value)
            field['version'] += 1
            field['slots'][offset] = dict(value=value, version=field['version'], write_event=index)
        elif op == 'CONTAINER_READ':
            slot = field['slots'].get(offset)
            if slot is None or self.resolve(actor, event['observed_object']) != slot['value']:
                raise ValueError('CONTAINER_READ_WITHOUT_REACHING_WRITE')
            self.live(slot['value'])
            read = dict(deepcopy(slot), owner=token, offset=offset, actor=actor, event_index=index)
            self.container_reads[index] = read
            self.bind(actor, event['result'], slot['value'], 'CONTAINER_FIELD', read)
        elif op == 'CONTAINER_INVALIDATE':
            field['version'] += 1
            field['slots'].clear()
        elif op == 'CONTAINER_RELEASE':
            self.states[token]['lifecycle'] = 'RELEASED'
        else:
            raise ValueError('CONTAINER_OPERATION_UNSUPPORTED')
        self.trace.append(dict(event_index=index, op=op, actor=actor, token=token))
