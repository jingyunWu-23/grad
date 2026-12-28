"""Q1/Q3 共用的固定宽度表达式类型检查和 SMT-LIB 转换。"""


class PredicateError(ValueError):
    """表示不受支持、类型错误或引用不完整的谓词表达式。"""
    pass


def compile_predicate(node, widths, symbols, reads=None):
    """返回 (SMT 表达式, 类型, 引用字段)，整数使用模 2^width 位向量。"""
    if set(node) == {'read_event_id'}:
        if reads is None or node['read_event_id'] not in reads:
            raise PredicateError('snapshot must reference a validated observation')
        symbol, width, field = reads[node['read_event_id']]
        return symbol, width, {field}
    if set(node) == {'field_id'}:
        field = node['field_id']
        if field not in widths:
            raise PredicateError('unknown field: ' + field)
        return symbols[field], widths[field], {field}
    if set(node) == {'const_int', 'width'}:
        width = node['width']
        value = node['const_int']
        if type(width) is not int or not 1 <= width <= 64 or type(value) is not int or not 0 <= value < 2 ** width:
            raise PredicateError('constant outside unsigned bit-vector width')
        return f'(_ bv{value} {width})', width, set()
    if set(node) == {'const_bool'} and type(node['const_bool']) is bool:
        return str(node['const_bool']).lower(), 'bool', set()
    if set(node) != {'op', 'args'}:
        raise PredicateError('invalid expression node')
    op = node['op']
    operators = {'EQ': '=', 'NE': 'distinct', 'AND': 'and', 'OR': 'or', 'NOT': 'not',
                 'IMPLIES': '=>', 'ULE': 'bvule', 'ADD': 'bvadd', 'SUB': 'bvsub', 'BAND': 'bvand'}
    if op not in operators or len(node['args']) != (1 if op == 'NOT' else 2):
        raise PredicateError('unsupported operator or arity')
    args = [compile_predicate(arg, widths, symbols, reads) for arg in node['args']]
    types = [arg[1] for arg in args]
    if op in ('AND', 'OR', 'NOT', 'IMPLIES'):
        if any(kind != 'bool' for kind in types):
            raise PredicateError('boolean operand required')
        kind = 'bool'
    else:
        if types[0] != types[1] or (op in ('ULE', 'ADD', 'SUB', 'BAND') and types[0] == 'bool'):
            raise PredicateError('operand type or width mismatch')
        kind = types[0] if op in ('ADD', 'SUB', 'BAND') else 'bool'
    return '(' + operators[op] + ' ' + ' '.join(arg[0] for arg in args) + ')', kind, set().union(*(arg[2] for arg in args))
