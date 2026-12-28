"""SRCU 正常读者协议的有限域前提；不推断初始化、销毁或异步回调。"""


def active_domains(scenario):
    """校验场景显式提供的初始化和存活证据，返回精确域 ID 映射。"""
    domains = {}
    supplied = scenario.get('srcu_domains', [])
    if not isinstance(supplied, list):
        raise ValueError('SRCU_DOMAIN_ASSUMPTION_INVALID')
    for domain in supplied:
        if not isinstance(domain, dict):
            raise ValueError('SRCU_DOMAIN_ASSUMPTION_INVALID')
        identity = domain.get('domain_id')
        if not isinstance(
            identity,
            str
        ) or not identity or identity in domains or not domain.get('evidence') or \
           domain.get('initialized') is not True or domain.get('lifetime') != 'ACTIVE_UNCHANGED':
            raise ValueError('SRCU_DOMAIN_ASSUMPTION_INVALID')
        domains[identity] = domain
    return domains
