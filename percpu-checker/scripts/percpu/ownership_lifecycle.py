"""显式分配代次、owner 字段与有保护 fd 快照的有限生命周期，不把地址复用视为同一对象。"""
from copy import deepcopy
import re

from percpu.ownership_model import validate_model


ASSUMPTIONS = (
    'complete_allocation_field_and_reference_events', 'observed_apis_resolve_to_reviewed_definitions',
    'recorded_source_branch_conditions_hold', 'no_unlisted_concurrent_mutation',
    'valid_non_poison_execution', 'socket_references_and_wmem_not_saturated',
    'positive_wmem_charge_and_bias_protocol', 'pinned_fd_lookup_mode_recorded',
    'destructor_has_only_reviewed_owner_release_effect',
    'allocation_epochs_record_completed_free_or_observed_reuse',
)


class OwnershipState:
    """以 kind/address/epoch 为身份；初始普通 sock 引用与 skb 写内存保护分开计数。"""

    extra_allocation_kinds = ()

    def __init__(self, model):
        """有限事件只核对输入记录，不能认证记录来自真实运行时采集。"""
        self.model = model
        self.instances = {}
        self.states = {}
        self.addresses = {}
        self.epochs = {}
        self.values = {}
        self.fd = {}
        self.fd_versions = {}
        self.guards = {}
        self.trace = []
        self.comparisons = []

    def resolve(self, actor, name):
        """读取局部快照时保留 actor 作用域，不重新查询已复用的 fd。"""
        if isinstance(name, str) and name.startswith('$'):
            if (actor, name) not in self.values:
                raise ValueError('OWNER_SNAPSHOT_NOT_BOUND')
            return self.values[actor, name]['token']
        if name not in self.instances:
            raise ValueError('OWNER_INSTANCE_NOT_ALLOCATED')
        return self.instances[name]

    def live(self, token, kind=None):
        """未知关闭效应与已释放代次都不能通过活跃对象检查。"""
        state = self.states.get(token)
        if state is None or state['lifecycle'] != 'LIVE' or (kind is not None and token[0] != kind):
            raise ValueError('OWNER_ALLOCATION_EPOCH_NOT_LIVE_OR_WRONG_KIND')
        return state

    def bind(self, actor, name, token, role, source):
        """保存字段读取发生时的对象代次和来源，后续槽位重写不替换旧快照。"""
        if not isinstance(name, str) or not name.startswith('$'):
            raise ValueError('OWNER_RESULT_ALIAS_REQUIRED')
        self.values[actor, name] = dict(token=token, role=role, source=source)

    def allocate(self, event):
        """同一地址只有旧代次明确释放后才可分配新代次，不能靠换名字绕过 ABA。"""
        identity = event.get('instance')
        address = event.get('address')
        epoch = event.get('epoch')
        kind = event.get('kind')
        if len(self.instances) >= 32 or not isinstance(identity, str) or not identity or identity.startswith('$') or identity in self.instances or kind not in ('sock', 'socket', 'file', 'skb', 'fdtable') + self.extra_allocation_kinds:
            raise ValueError('OWNER_ALLOCATION_ID_OR_KIND_BUDGET')
        if not isinstance(address, str) or not re.fullmatch(r'0x[0-9a-fA-F]{1,16}', address) or type(epoch) is not int or epoch < 1:
            raise ValueError('OWNER_ADDRESS_OR_EPOCH_INVALID')
        address = int(address, 16)
        if not address or address % self.model['pointer_bytes']:
            raise ValueError('OWNER_ADDRESS_ALIGNMENT_INVALID')
        prior = self.addresses.get(address)
        if prior is not None and self.states[prior]['lifecycle'] != 'RELEASED':
            raise ValueError('OWNER_ADDRESS_STILL_LIVE_OR_UNKNOWN')
        if epoch <= self.epochs.get(address, 0):
            raise ValueError('OWNER_ALLOCATION_EPOCH_REUSED')
        token = kind, address, epoch
        state = dict(instance=identity, lifecycle='LIVE')
        if kind == 'sock':
            state.update(owners={event['actor']: 1}, wmem={}, full_socket=event.get('full_socket'))
        elif kind == 'skb':
            state.update(owner=None, destructor=None, owner_effect=None, shared_data_origin_shell=None, fresh=True)
        elif kind == 'socket':
            state['sk'] = None
        elif kind == 'file':
            state.update(socket=None, socket_file_ops=False, references=1, unassigned=1)
        self.instances[identity] = token
        self.states[token] = state
        self.addresses[address] = token
        self.epochs[address] = epoch
        return token

    def maybe_release_sock(self, token):
        """普通引用耗尽时，未完成的写内存保护仍可延迟逻辑释放。"""
        state = self.live(token, 'sock')
        if not state['owners'] and not state['wmem']:
            state['lifecycle'] = 'RELEASED'

    def orphan(self, token):
        """先执行原回调的已审阅释放效应，再清 owner；不能忽略其可能结束 socket 代次。"""
        skb = self.live(token, 'skb')
        owner = skb['owner']
        if owner is not None:
            core = self.live(owner, 'sock')
            identity = skb['instance']
            if skb['owner_effect'] == 'WMEM':
                if identity not in core['wmem']:
                    raise ValueError('OWNER_WMEM_RELEASE_WITHOUT_CHARGE')
                del core['wmem'][identity]
            elif skb['owner_effect'] == 'SOCK_REF':
                key = '@skb/' + identity
                if core['owners'].get(key, 0) < 1:
                    raise ValueError('OWNER_REFERENCE_RELEASE_WITHOUT_PIN')
                core['owners'][key] -= 1
                if not core['owners'][key]:
                    del core['owners'][key]
            self.maybe_release_sock(owner)
        skb.update(owner=None, destructor=None, owner_effect=None)

    def put_file(self, token):
        """最后 file 引用可能触发复杂 socket 关闭；未展开时将关联对象降为 Unknown。"""
        state = self.live(token, 'file')
        state['references'] -= 1
        if state['references'] < 0:
            raise ValueError('OWNER_FILE_REFERENCE_UNDERFLOW')
        if state['references'] == 0:
            state['lifecycle'] = 'RELEASED'
            socket = state['socket']
            if socket is not None and self.states[socket]['lifecycle'] == 'LIVE':
                self.states[socket]['lifecycle'] = 'UNKNOWN_CLOSE_EFFECT'
                core = self.states[socket]['sk']
                if core is not None and self.states[core]['lifecycle'] == 'LIVE':
                    self.states[core]['lifecycle'] = 'UNKNOWN_CLOSE_EFFECT'

    def fd_key(self, actor, event):
        """相同 fd 数字在不同文件表分配代次中不是同一槽位。"""
        table = self.resolve(actor, event['table'])
        self.live(table, 'fdtable')
        fd = event['fd']
        if type(fd) is not int or not 0 <= fd <= 65535:
            raise ValueError('OWNER_FD_NUMBER_OUTSIDE_SCOPE')
        return table, fd

    def apply(self, event, index):
        """仅解释列出的 owner/clone/fd 操作；没有模型的关闭或借用方式不补造保护。"""
        actor = event.get('actor')
        if not isinstance(actor, str) or not actor or actor.startswith('@'):
            raise ValueError('OWNER_ACTOR_INVALID')
        op = event.get('op')
        token = None
        if op == 'ALLOC':
            token = self.allocate(event)
        elif op == 'COMPARE_ROOTS':
            left = self.values[event.get('left_actor', actor), event['left']]
            right = self.values[event.get('right_actor', actor), event['right']]
            for value in (left, right):
                if value['token'] is not None:
                    self.live(value['token'], 'sock')
            relation = 'UNBOUND_ROOT' if left['token'] is None or right['token'] is None else 'SAME_ALLOCATION_TOKEN' if left['token'] == right['token'] else 'DIFFERENT_ALLOCATION_TOKENS'
            self.comparisons.append(dict(event_index=index, comparison_id=event.get('comparison_id', str(index)),
                                         relation=relation, left=deepcopy(left), right=deepcopy(right),
                                         allocation_epoch_checked=left['token'] is not None and right['token'] is not None,
                                         runtime_capture_authenticated=False))
            if event.get('require_equal', True) and relation != 'SAME_ALLOCATION_TOKEN':
                raise ValueError('OWNER_ROOT_INSTANCES_NOT_PROVEN_EQUAL')
        elif op == 'FD_INSTALL':
            token = self.resolve(actor, event['file'])
            file = self.live(token, 'file')
            fd = self.fd_key(actor, event)
            if fd in self.fd or file['unassigned'] < 1 or len(self.fd) >= 64:
                raise ValueError('OWNER_FD_INSTALL_INVALID_OR_NO_OWNED_FILE_REFERENCE')
            file['unassigned'] -= 1
            self.fd[fd] = token
            self.fd_versions[fd] = self.fd_versions.get(fd, 0) + 1
        elif op == 'FD_LOOKUP_PINNED':
            if event.get('mode') != 'PINNED_FGET':
                raise ValueError('OWNER_LIGHT_OR_UNKNOWN_FD_GUARD_UNSUPPORTED')
            fd = self.fd_key(actor, event)
            token = self.fd.get(fd)
            alias = event['result']
            if (actor, alias) in self.guards:
                raise ValueError('OWNER_FILE_GUARD_ALREADY_ACTIVE')
            if token is not None:
                self.live(token, 'file')['references'] += 1
                self.guards[actor, alias] = token
            self.bind(actor, alias, token, 'PINNED_FILE_LOOKUP', dict(fd=event['fd'], fd_table=fd[0], fd_generation=self.fd_versions.get(fd)))
        elif op == 'FD_CLOSE':
            fd = self.fd_key(actor, event)
            if fd not in self.fd:
                raise ValueError('OWNER_CLOSE_UNKNOWN_FD')
            token = self.fd.pop(fd)
            self.put_file(token)
        elif op == 'FD_PUT':
            token = self.guards.pop((actor, event['guard']), None)
            if token is None:
                raise ValueError('OWNER_FILE_GUARD_NOT_ACTIVE')
            self.put_file(token)
        else:
            token = self.resolve(actor, event['object'])
            state = self.live(token)
            if op == 'SOCKET_BIND':
                self.live(token, 'socket')
                core = self.resolve(actor, event['sock'])
                self.live(core, 'sock')
                state['sk'] = core
            elif op == 'SOCKET_CLEAR':
                self.live(token, 'socket')['sk'] = None
            elif op == 'FILE_BIND_SOCKET':
                self.live(token, 'file')
                socket = self.resolve(actor, event['socket'])
                self.live(socket, 'socket')
                state.update(socket=socket, socket_file_ops=True)
            elif op == 'FILE_TO_SOCKET':
                self.live(token, 'file')
                if (actor, event['object']) not in self.guards:
                    raise ValueError('OWNER_PINNED_FILE_GUARD_REQUIRED')
                socket = state['socket'] if state['socket_file_ops'] else None
                if socket is not None:
                    self.live(socket, 'socket')
                self.bind(actor, event['result'], socket, 'SOCKET_FROM_PINNED_FILE',
                          dict(file=token, guard_actor=actor, guard_alias=event['object'],
                               file_guard_origin=deepcopy(self.values[actor, event['object']])))
            elif op == 'FILE_GET':
                self.live(token, 'file')
                if state['references'] >= 1024:
                    raise ValueError('OWNER_FILE_REFERENCE_BUDGET')
                state['references'] += 1
                state['unassigned'] += 1
            elif op == 'FILE_PUT':
                self.live(token, 'file')
                if state['unassigned'] < 1:
                    raise ValueError('OWNER_FILE_PUT_WITHOUT_UNASSIGNED_REFERENCE')
                state['unassigned'] -= 1
                self.put_file(token)
            elif op in ('SOCK_GET_NOT_ZERO', 'SOCK_PUT'):
                self.live(token, 'sock')
                if op == 'SOCK_GET_NOT_ZERO':
                    success = bool(state['owners'])
                    if event.get('success') is not success:
                        raise ValueError('OWNER_SOCKET_REF_RESULT_NOT_RECORDED_OR_CONFLICTING')
                    if success:
                        if sum(state['owners'].values()) >= 1024:
                            raise ValueError('OWNER_SOCKET_REF_BUDGET')
                        state['owners'][actor] = state['owners'].get(actor, 0) + 1
                else:
                    if state['owners'].get(actor, 0) < 1:
                        raise ValueError('OWNER_SOCKET_PUT_WITHOUT_REFERENCE')
                    state['owners'][actor] -= 1
                    if not state['owners'][actor]:
                        del state['owners'][actor]
                    self.maybe_release_sock(token)
            elif op in ('OWNER_R', 'OWNER_W', 'OWNER_SAFE'):
                self.live(token, 'skb')
                core_token = self.resolve(actor, event['sock'])
                core = self.live(core_token, 'sock')
                if op == 'OWNER_W' and core['full_socket'] is not True:
                    raise ValueError('OWNER_NON_FULL_SOCKET_WMEM_BRANCH_UNSUPPORTED')
                if op == 'OWNER_SAFE':
                    success = bool(core['owners'])
                    if event.get('success') is not success:
                        raise ValueError('OWNER_SAFE_REF_RESULT_NOT_RECORDED_OR_CONFLICTING')
                    if not success:
                        self.trace.append(dict(event_index=index, op=op, actor=actor, token=token, effect='NO_OWNER_CHANGE'))
                        return
                    key = '@skb/' + state['instance']
                    if sum(core['owners'].values()) >= 1024:
                        raise ValueError('OWNER_SOCKET_REF_BUDGET')
                    core['owners'][key] = core['owners'].get(key, 0) + 1
                self.orphan(token)
                core = self.live(core_token, 'sock')
                if op == 'OWNER_W':
                    charge = event.get('truesize')
                    if type(charge) is not int or not 1 <= charge <= 2 ** 20:
                        raise ValueError('OWNER_POSITIVE_WMEM_CHARGE_REQUIRED')
                    core['wmem'][state['instance']] = charge
                state.update(owner=core_token, destructor={'OWNER_R': 'sock_rfree', 'OWNER_W': 'sock_wfree', 'OWNER_SAFE': 'sock_efree'}[op],
                             owner_effect={'OWNER_R': 'NONE', 'OWNER_W': 'WMEM', 'OWNER_SAFE': 'SOCK_REF'}[op], fresh=False)
            elif op == 'ORPHAN':
                self.orphan(token)
                state['fresh'] = False
            elif op == 'SKB_LAST_RELEASE':
                self.live(token, 'skb')
                if event.get('last_reference_recorded') is not True:
                    raise ValueError('OWNER_LAST_SKB_REFERENCE_NOT_PROVEN')
                self.orphan(token)
                state['lifecycle'] = 'RELEASED'
            elif op in ('CLONE_INTO', 'HEADER_COPY_FROM'):
                self.live(token, 'skb')
                original = self.resolve(actor, event['source'])
                self.live(original, 'skb')
                if token == original:
                    raise ValueError('OWNER_CLONE_REQUIRES_DISTINCT_SHELL')
                if op == 'CLONE_INTO':
                    if not state['fresh'] or state['owner'] is not None or state['destructor'] is not None:
                        raise ValueError('OWNER_CLONE_DESTINATION_NOT_FRESH')
                    state.update(owner=None, destructor=None, owner_effect=None, shared_data_origin_shell=original)
                state['fresh'] = False
                # header copy 本身保留目标 owner；clone 的清空动作由上面的独立规则承担。
            elif op in ('READ_SKB_SK', 'READ_SOCKET_SK'):
                source_kind = 'skb' if op == 'READ_SKB_SK' else 'socket'
                self.live(token, source_kind)
                # 从文件查询得到的借用 socket 指针只能在原文件保护仍有效时解引用。
                origin = self.values.get((actor, event['object']), {})
                if source_kind == 'socket' and origin.get('role') == 'SOCKET_FROM_PINNED_FILE':
                    guard = origin['source']
                    if self.guards.get((guard['guard_actor'], guard['guard_alias'])) != guard['file']:
                        raise ValueError('OWNER_DERIVED_SOCKET_GUARD_EXPIRED')
                core = state['owner'] if source_kind == 'skb' else state['sk']
                if core is not None:
                    self.live(core, 'sock')
                source = dict(receiver=token)
                if isinstance(event['object'], str) and event['object'].startswith('$'):
                    source['receiver_origin'] = deepcopy(self.values[actor, event['object']])
                self.bind(actor, event['result'], core, 'SKB_OWNER' if source_kind == 'skb' else 'SOCKET_CORE', source)
            else:
                raise ValueError('OWNER_OPERATION_UNSUPPORTED')
        self.trace.append(dict(event_index=index, op=op, actor=actor, token=token))


def verify_ownership_trace(scenario, model, config_hash):
    """核对给定分配/字段/保护记录中的代次关系，不能把合成记录称为真实运行采集。"""
    validated = validate_model(model, config_hash)
    if validated['result'] != 'VALIDATED_OWNER_FIELD_CONTRACT':
        return dict(result='Unknown', verdict='Unknown', retain_candidate=True, reason=validated.get('reason'))
    state = None
    try:
        if scenario.get('model_id') != model['model_id'] or type(scenario.get('schema_version')) is not int or scenario['schema_version'] != 1:
            raise ValueError('OWNER_TRACE_MODEL_OR_SCHEMA_MISMATCH')
        if any(scenario.get('assumptions', {}).get(name) is not True for name in ASSUMPTIONS):
            raise ValueError('OWNER_TRACE_EXPLICIT_CAPTURE_ASSUMPTIONS_REQUIRED')
        events = scenario.get('events')
        if not isinstance(events, list) or not 1 <= len(events) <= 128:
            raise ValueError('OWNER_TRACE_EVENT_BUDGET')
        state = OwnershipState(model)
        for index, event in enumerate(events):
            state.apply(event, index)
    except (OSError, TypeError, ValueError, KeyError, AttributeError) as error:
        return dict(result='Unknown', verdict='Unknown', retain_candidate=True, runtime_instance_proven=False,
                    reason=str(error), trace=state.trace if state else [], comparisons=state.comparisons if state else [])
    return dict(result='VERIFIED_LISTED_ALLOCATION_TRACE', verdict='Unknown', retain_candidate=True,
                runtime_instance_proven=False, allocation_identity_checked_in_supplied_trace=True,
                scope='SOURCE_BOUND_MODEL_WITH_SUPPLIED_COMPLETE_EPOCH_RECORDS_NOT_AUTHENTICATED_RUNTIME_CAPTURE',
                model_id=model['model_id'], comparisons=state.comparisons, trace=state.trace,
                final_instances=[dict(token=token, state=entry) for token, entry in state.states.items()])
