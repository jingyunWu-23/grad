"""受限 IR 标量表达式；符号按函数/实参序号隔离，用户文本不直接进入 SMT。"""
import re

from percpu.predicates import PredicateError


def compile_value(node, width, function_id, symbols, depth=0, budget=None, read_values=None):
    """在深度、节点预算和位宽约束内编译标量 AST，读取必须绑定实际快照。"""
    if budget is None:
        budget = [256]
    if depth > 32 or budget[0] == 0 or not isinstance(
        node,
        dict
    ) or type(width) is not int or not 1 <= width <= 64:
        raise PredicateError('invalid scalar expression or depth')
    budget[0] -= 1
    if type(node.get('width')) is not int or node['width'] != width:
        raise PredicateError('scalar expression width mismatch')
    if set(node) == {'read_access_site_id', 'width'}:
        reference = (function_id, node['read_access_site_id'])
        if read_values is None or reference not in read_values or read_values[reference][1] != width:
            raise PredicateError('actual task read snapshot unavailable or width mismatch')
        return read_values[reference][0]
    if set(node) == {'constant_unsigned', 'width'}:
        value = node['constant_unsigned']
        if not isinstance(
            value,
            str
        ) or not re.fullmatch(r'0|[1-9][0-9]{0,19}', value) or int(value) >= 2 ** width:
            raise PredicateError('scalar constant outside bit-vector width')
        return f'(_ bv{int(value)} {width})'
    if set(node) == {'parameter_index', 'width'}:
        index = node['parameter_index']
        if type(index) is not int or index < 0:
            raise PredicateError('invalid scalar parameter index')
        key = function_id, index
        if key not in symbols:
            symbols[key] = (f'input_{len(symbols)}', width)
        name, known_width = symbols[key]
        if known_width != width:
            raise PredicateError('parameter used with inconsistent width')
        return name
    operators = {'ADD': 'bvadd', 'SUB': 'bvsub', 'BAND':'bvand', 'BOR':'bvor', 'BXOR':'bvxor', 'EQ': '=', 'NE': 'distinct',
                 'ULT': 'bvult', 'ULE': 'bvule', 'SLT': 'bvslt', 'SLE': 'bvsle',
                 'UGT': 'bvugt', 'UGE': 'bvuge', 'SGT': 'bvsgt', 'SGE': 'bvsge'}
    if set(node) == {'op', 'args', 'width'} and node['op'] in ('TRUNC', 'ZEXT', 'SEXT'):
        args = node['args']
        if not isinstance(args, list) or len(args) != 1 or not isinstance(args[0], dict):
            raise PredicateError('invalid integer cast arity')
        source_width = args[0].get('width')
        if type(source_width) is not int or (node['op'] == 'TRUNC' and source_width <= width) or (node['op'] != 'TRUNC' and source_width >= width):
            raise PredicateError('integer cast width mismatch')
        value = compile_value(
            args[0],
            source_width,
            function_id,
            symbols,
            depth+1,
            budget,
            read_values
        )
        if node['op'] == 'TRUNC':
            return f'((_ extract {width-1} 0) {value})'
        operation = 'zero_extend' if node['op'] == 'ZEXT' else 'sign_extend'
        return f'((_ {operation} {width-source_width}) {value})'
    if set(node) == {'op', 'args', 'width'} and node['op'] == 'SELECT':
        args = node['args']
        if not isinstance(args, list) or len(args) != 3:
            raise PredicateError('invalid select arity')
        condition = compile_value(args[0], 1, function_id, symbols, depth + 1, budget, read_values)
        left, right = [compile_value(
            arg,
            width,
            function_id,
            symbols,
            depth + 1,
            budget,
            read_values
        ) for arg in args[1:]]
        return f'(ite (= {condition} (_ bv1 1)) {left} {right})'
    if set(node) == {'op', 'args', 'width'} and node['op'] in operators:
        args = node['args']
        if not isinstance(args, list) or len(args) != 2:
            raise PredicateError('invalid scalar operator arity')
        comparison = node['op'] not in ('ADD', 'SUB', 'BAND', 'BOR', 'BXOR')
        operand_width = args[0].get('width') if isinstance(args[0], dict) else None
        if (comparison and width != 1) or (not comparison and operand_width != width):
            raise PredicateError('scalar operator result width mismatch')
        left, right = [compile_value(
            arg,
            operand_width,
            function_id,
            symbols,
            depth + 1,
            budget,
            read_values
        ) for arg in args]
        expression = f'({operators[node["op"]]} {left} {right})'
        return f'(ite {expression} (_ bv1 1) (_ bv0 1))' if comparison else expression
    raise PredicateError('unsupported scalar expression')


def bitvector_model(model):
    """解析求解器的有限位向量赋值，保持无符号模运算语义。"""
    pattern = r'([A-Za-z_][A-Za-z_0-9]*)\s+\(\)\s+\(_\s+BitVec\s+\d+\)\s+(#x[0-9a-fA-F]+|#b[01]+|\(_\s+bv\d+\s+\d+\))'
    values = {}
    for name, value in re.findall(pattern, model):
        if value.startswith('#x'):
            values[name] = int(value[2:], 16)
        elif value.startswith('#b'):
            values[name] = int(value[2:], 2)
        else:
            values[name] = int(re.search(r'bv(\d+)', value).group(1))
    return values
