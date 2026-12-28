"""同步状态转移原型；调用来源及 CFG 合并由后续 IR 分析提供。"""
from dataclasses import dataclass, field
from enum import Enum


class State(str, Enum):
    """显式区分启用、禁用和未知，未知入口不能自动视为受保护。"""
    ENABLED = 'ENABLED'
    DISABLED = 'DISABLED'
    UNKNOWN = 'UNKNOWN'


@dataclass
class SyncState:
    # 深度只记录已证实的 disable，不推测入口隐含状态。
    """累计已证明的抢占、迁移和 BH 深度，并按令牌保存 IRQ 状态。"""
    preempt_depth: int = 0
    migrate_depth: int = 0
    bh_depth: int = 0
    irq: State = State.UNKNOWN
    saved_irq: dict = field(default_factory=dict)

    @property
    def cpu_pinned(self):
        """仅在已知抢占或迁移禁用深度非零时认定 CPU 固定。"""
        return bool(self.preempt_depth or self.migrate_depth)

    @property
    def bh(self):
        """只将非零已证实深度标成禁用，零深度不推断入口 BH 已启用。"""
        return State.DISABLED if self.bh_depth else State.UNKNOWN

    def apply(self, api, token=None):
        """返回是否支持该操作；未知 API 不产生假定的保护效果。"""
        if api in ('preempt_disable', 'get_cpu', 'get_cpu_ptr'):
            self.preempt_depth += 1
        elif api in ('preempt_enable', 'put_cpu', 'put_cpu_ptr'):
            self.preempt_depth = max(0, self.preempt_depth - 1)
        elif api == 'migrate_disable':
            self.migrate_depth += 1
        elif api == 'migrate_enable':
            self.migrate_depth = max(0, self.migrate_depth - 1)
        elif api == 'local_bh_disable':
            self.bh_depth += 1
        elif api == 'local_bh_enable':
            self.bh_depth = max(0, self.bh_depth - 1)
        elif api == 'local_irq_disable':
            self.irq = State.DISABLED
        elif api == 'local_irq_enable':
            self.irq = State.ENABLED
        elif api == 'local_irq_save':
            if token is None:
                return False
            self.saved_irq[token] = self.irq
            self.irq = State.DISABLED
        elif api == 'local_irq_restore':
            self.irq = self.saved_irq.pop(token, State.UNKNOWN)
        else:
            return False
        return True
