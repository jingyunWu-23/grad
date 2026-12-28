"""有限对象集合上的符号地址和堆字段弱更新，保留所有可能别名。"""
from percpu.scalar_values import compile_value


MAX_HEAP_FIELDS = 32


def base_pointer(value, displacement=0):
    """累加 GEP 后每个选择分支都须是基址，不能把 container_of 的相消偏移判成内部指针。"""
    displacement += value.get('byte_offset', 0)
    if value.get('materialized'):
        return False
    if value.get('kind') == 'POINTER_SELECT':
        return base_pointer(value['left'], displacement) and base_pointer(value['right'], displacement)
    return displacement == 0


def materialized_pointer(value):
    """任一候选已物化 CPU 地址时，不把它当作普通堆字段地址。"""
    if value.get('materialized'):
        return True
    if value.get('kind') == 'POINTER_SELECT':
        return materialized_pointer(value['left']) or materialized_pointer(value['right'])
    return False


class PointerModel:
    """指针按对象和偏移分开求值；句柄/字段读取跨入口传递时仍引用原 SSA 快照。"""

    def __init__(self, allocations, loads, scalars, parameters, declarations, clauses):
        """连接有限分配、读取和符号约束，按对象与字段保存别名候选。"""
        self.allocations = allocations
        self.loads = loads
        self.scalars = scalars
        self.parameters = parameters
        self.declarations = declarations
        self.clauses = clauses
        self.static_objects = {}
        self.expressions = {}

    def materialize(self, expression):
        """复合地址导出为整数符号，反例可直接恢复其实际对象和偏移。"""
        if expression.lstrip('-').isdigit() or expression.replace('_', '').isalnum():
            return expression
        if expression not in self.expressions:
            name = f'pointer_expr_{len(self.expressions)}'
            self.expressions[expression] = name
            self.declarations.append(f'(declare-const {name} Int)')
            self.clauses.append(f'(= {name} {expression})')
        return self.expressions[expression]

    def address(self, value, invocation):
        """只解释已导出的精确来源、读取和 SELECT；不凭指针名字推断对象。"""
        kind = value['kind']
        source = value.get('pointer_invocation_id', invocation)
        offset = value.get('byte_offset', 0)
        if type(offset) is not int:
            raise ValueError('POINTER_FIXED_OFFSET_REQUIRED')
        if kind == 'NULL':
            return '0', str(offset)
        if kind == 'ALLOCATION':
            source = value.get('allocation_invocation_id', source)
            key = source, value['access_site_id']
            if key not in self.allocations:
                raise ValueError('ALLOCATION_REFERENCE_NOT_AVAILABLE')
            return self.allocations[key], str(offset)
        if kind == 'HANDLE_LOAD':
            key = source, value['access_site_id']
            if key not in self.loads:
                raise ValueError('POINTER_DEFINITION_NOT_AVAILABLE_IN_INVOCATION')
            return self.loads[key], str(offset)
        if kind in ('STATIC_OBJECT', 'STACK_OBJECT'):
            identity = value.get('global_id') or (source, value['access_site_id'])
            if identity not in self.static_objects:
                self.static_objects[identity] = str(-len(self.static_objects) - 1)
            return self.static_objects[identity], str(offset)
        if kind == 'POINTER_SELECT':
            selector = compile_value(
                value['expression'], 1, source, self.parameters, read_values=self.scalars,
            )
            left, left_offset = self.address(value['left'], source)
            right, right_offset = self.address(value['right'], source)
            condition = f'(= {selector} (_ bv1 1))'
            obj = left if left == right else self.materialize(f'(ite {condition} {left} {right})')
            displacement = left_offset if left_offset == right_offset else f'(ite {condition} {left_offset} {right_offset})'
            if offset:
                displacement = f'(+ {displacement} {offset})'
            return obj, self.materialize(displacement)
        raise ValueError('POINTER_EXPRESSION_UNSUPPORTED')


def alias(left, right):
    """动态字段只有对象和偏移同时相等才命中；不能只比较字段编号。"""
    return (
        f'(and (= {left["storage_object_expression"]} {right["storage_object_expression"]}) '
        f'(= {left["storage_offset_expression"]} {right["storage_offset_expression"]}))'
    )


def field_formulas(loads, stores, initial_cells=()):
    """写入保留别名条件：只覆盖实际命中的单元，其他对象的旧值仍可到达。"""
    if sum(bool(item.get('heap_field')) for item in loads + stores) > MAX_HEAP_FIELDS:
        raise ValueError('HEAP_FIELD_OPERATION_LIMIT_EXCEEDED')
    obligations = []
    for load in loads:
        available = [
            f'(and {alias(load, store)} (< {store["time_symbol"]} {load["time_symbol"]}))'
            for store in stores
        ]
        initial_known = (load['storage_object_expression'], load['storage_offset_expression']) in initial_cells
        initial = '(or ' + ' '.join(
            f'(and (= {load["storage_object_expression"]} {obj}) (= {load["storage_offset_expression"]} {offset}))'
            for obj, offset in initial_cells
        ) + ')' if initial_cells else 'false'
        initialized = 'true' if initial_known else '(or ' + initial + ' ' + ' '.join(available) + ')'
        no_prior = [
            f'(or (not {alias(load, store)}) (< {load["time_symbol"]} {store["time_symbol"]}))'
            for store in stores
        ]
        alternatives = [f'(and {initial} (= {load["object_expression"]} 0) ' + ' '.join(no_prior) + ')']
        for store in stores:
            latest = [
                f'(or (not {alias(load, other)}) '
                f'(< {other["time_symbol"]} {store["time_symbol"]}) '
                f'(< {load["time_symbol"]} {other["time_symbol"]}))'
                for other in stores
                if other is not store
            ]
            alternatives.append(
                f'(and {alias(load, store)} '
                f'(< {store["time_symbol"]} {load["time_symbol"]}) '
                f'(= {load["object_expression"]} {store["object_expression"]}) '
                + ' '.join(latest) + ')'
            )
        value = '(or ' + ' '.join(alternatives) + ')' if alternatives else 'false'
        obligations.append(dict(
            access_site_id=load['access_site_id'],
            invocation_id=load['invocation_id'],
            condition=initialized,
            value_clause=value,
            handle_id=load['handle_id'],
        ))
    return obligations


def heap_address_condition(event, objects, width, initial_cells=()):
    """存储单元和队列头必须指向已建模堆对象的界内对齐区域。"""
    obj = event['storage_object_expression']
    offset = event['storage_offset_expression']
    choices = [
        f'(and (= {obj} {number}) (>= {offset} 0) '
        f'(<= (+ {offset} {width}) {item["object_size"]}) (= (mod {offset} 8) 0))'
        for number, item in objects.items()
        if item['allocation_family'] == 'HEAP'
    ]
    if width == 8:
        choices.extend(
            f'(and (= {obj} {storage}) (= {offset} {position}))'
            for storage, position in initial_cells
        )
    return '(or ' + ' '.join(choices) + ')' if choices else 'false'


def overlap(left, right, left_width=8, right_width=8):
    """按实际运行时对象和区间检查覆盖，包括 SELECT 产生的条件化偏移。"""
    return (
        f'(and (= {left["storage_object_expression"]} {right["storage_object_expression"]}) '
        f'(< {left["storage_offset_expression"]} (+ {right["storage_offset_expression"]} {right_width})) '
        f'(< {right["storage_offset_expression"]} (+ {left["storage_offset_expression"]} {left_width})))'
    )
