"""生成面向复核的分组报告与相对路径证据索引，不改变检测结论和原始模型回答。"""
from collections import Counter
import html
import json
import os
from pathlib import Path
from urllib.parse import quote

from percpu.json_io import atomic_json


REASONS = {
    'LISTED_HARDIRQ_CONTINUITY_RESOLVED_OTHER_CALLERS_UNVERIFIED': '列出硬中断路线的 CPU 连续性已解决；其他调用者及入口覆盖仍待核实',
    'SEQCOUNT_SUBOBLIGATIONS_RESOLVED_REMAINING_GLOBAL_EVIDENCE': '已核对真实 seqcount 区间与局部协议义务；完整入口、所有写者及其他不变量仍待核实',
    'SEMANTIC_UNKNOWN': '模型未提供足够的语义证据',
    'OFFLINE_RESPONSE_REQUIRED': '尚未提供模型响应',
    'OFFLINE_RESPONSE_REJECTED': '离线响应未通过语义校验',
    'ONLINE_RESPONSE_REJECTED': '在线响应未通过语义校验',
    'NO_VALIDATED_INVARIANTS': '所有不变量均未通过校验',
    'PARTIALLY_VALIDATED_CANDIDATES': '部分不变量通过校验，其他项仍被拒绝',
    'PREDICATE_INVALID': '谓词或字段引用不符合校验要求',
    'REFERENCE_INVALID': '实体或访问引用不符合证据绑定',
    'PROVIDER_ERROR': '模型服务调用失败',
    'RQ3_REVIEW_REQUEST_GROUP_LIMIT': '请求组预算不足，尚未复核',
    'LISTED_HARDIRQ_PATHS_ARE_CPU_AFFINE': '列出的硬中断路径不可迁移，其他调用者覆盖尚未证明',
    'SEMANTIC_OR_MIGRATION_FEASIBILITY_NOT_CONFIRMED': '语义要求或可迁移性尚未完整证明',
    'DYNAMIC_ITERATION_IDENTITY_NOT_PROVEN': '循环中动态分配代次尚未证明',
    'ACQUIRE_USE_CONTEXT_NOT_BOUND': '获取与使用尚未绑定到已知入口',
    'SOURCE_LOCATION_OR_SCALAR_TYPE_REQUIRED': '缺少可校验的源码位置或标量类型',
    'SAME_CPU_REQUIRED_NOT_PROVEN': '读写目标为同一 CPU 实例尚未证明',
}
PATH_KEYS = {'file', 'directory', 'source', 'source_root', 'ir', 'index', 'input', 'output',
             'path', 'response', 'manifest', 'database', 'config', 'solver', 'scanner',
             'module', 'input_index', 'report_file', 'queue_bindings_file', 'root_provenance_file'}


def relative_path(path, base):
    """所有产物链接相对所属报告目录，迁移时只需保持目录间相对布局。"""
    return Path(os.path.relpath(Path(path).resolve(), Path(base).resolve())).as_posix()


def portable_value(value, base, key=''):
    """只转换明确的绝对路径字段，不改 ID、哈希、源码、谓词或模型自然语言。"""
    if isinstance(value, dict):
        converted = {name: portable_value(item, base, name) for name, item in value.items()}
        file = value.get('file')
        directory = value.get('directory')
        if isinstance(file, str) and isinstance(directory, str) and Path(directory).is_absolute() and not Path(file).is_absolute():
            converted['file'] = relative_path(Path(directory) / file, base)
        return converted
    if isinstance(value, list):
        return [portable_value(item, base, key) for item in value]
    if isinstance(value, str) and (key in PATH_KEYS or key.endswith(('_path', '_file', '_directory'))):
        if Path(value).is_absolute():
            return relative_path(value, base)
    return value



def rebase_report(report, evidence_dir):
    """读取声明了相对基准的机器报告时，将路径在内存中绑定到原报告目录。"""
    def resolve(value, key=''):
        """只解析路径字段，保留原始源码和模型文字。"""
        if isinstance(value, dict):
            return {name: resolve(item, name) for name, item in value.items()}
        if isinstance(value, list):
            return [resolve(item, key) for item in value]
        if isinstance(value, str) and (key in PATH_KEYS or key.endswith(('_path', '_file', '_directory'))):
            if value and not Path(value).is_absolute():
                return str((evidence_dir / value).resolve())
        return value
    return resolve(report) if report.get('path_base') == 'REPORT_DIRECTORY' else report

def load_optional(path):
    """仅加载已存在的 JSON 证据，缺失或损坏不能伪装为验证通过。"""
    try:
        return json.loads(path.read_text())
    except (OSError, ValueError):
        return None


def cell(value):
    """转义表格单元，防止源码或模型文本改变报告结构。"""
    return html.escape(str(value), quote=False).replace('|', '&#124;').replace('\n', '<br>')


def link(label, path):
    """对相对链接进行 URL 编码，支持中文、空格和 Markdown 特殊字符。"""
    return f'[{cell(label)}]({quote(path, safe="/.-_")})'


def explanation(validation):
    """显示人可读原因并保留内部码，嵌套响应拒绝给出具体内层原因。"""
    nested = validation.get('validation', {})
    reason = validation.get('reason')
    rejected = reason in ('OFFLINE_RESPONSE_REJECTED', 'ONLINE_RESPONSE_REJECTED')
    code = (nested.get('code') if rejected else reason) or validation.get('code') or nested.get('code') or validation.get('result', 'UNKNOWN')
    text = REASONS.get(code, validation.get('interpretation') or validation.get('detail') or code)
    detail = nested.get('reason') if rejected else None
    return f'{text}（{code}）' + (f'；{detail}' if detail else '')


def conclusion(validation):
    """有限 SAT/UNSAT 与 Unknown、静态排除分开，不把任何模型结果写成确认漏洞。"""
    status = validation.get('result', 'Unknown')
    if status == 'SAT':
        return '有限 SAT：模型候选，未确认漏洞'
    if status == 'UNSAT':
        return '有限 UNSAT：仅排除所列场景'
    if validation.get('retain_candidate') is False:
        return '有限排除：仅限已证明的保护条件'
    return 'Unknown：保留候选'


def path_stage(paths, summary):
    """区分未执行与执行后的 Unknown；只依据实际路径产物给出计数。"""
    if not isinstance(paths, list) or not isinstance(summary, dict) or not paths:
        return dict(status='NOT_RUN', text='未执行：没有路径验证产物', counts={})
    counts = Counter(item.get('result', {}).get('result', 'Unknown') for item in paths)
    traces = sum('trace' in item for item in paths)
    text = f"已进入路径验证：{len(paths)} 条记录，SAT {counts['SAT']} / UNSAT {counts['UNSAT']} / Unknown {counts['Unknown']}"
    text += f'；生成 {traces} 条轨迹'
    return dict(status='COMPLETED_WITH_UNKNOWN' if counts['Unknown'] else 'COMPLETED',
                text=text, counts=dict(counts), trace_count=traces)



def predicate_text(node, catalog, depth=0):
    """将有界谓词展示为可读表达式，读取快照使用函数和行号，不推断字段名称。"""
    if not isinstance(node, dict) or depth > 24:
        return '不合规表达式：见原文'
    if 'read_event_id' in node:
        event = catalog.get(node['read_event_id'], {})
        function = catalog.get(event.get('function_id'), {}).get('name', '未知函数')
        source = catalog.get(event.get('source_location_id'), {})
        reads = [key for key, value in catalog.items() if value.get('kind', '').upper() == 'ACCESS_EVENT' and value.get('operation') == 'READ']
        ordinal = reads.index(node['read_event_id']) + 1 if node['read_event_id'] in reads else '?'
        return f"读取快照R{ordinal}({function}:{source.get('line', '?')})"
    if 'field_id' in node:
        field = catalog.get(node['field_id'], {})
        fields = [key for key, value in catalog.items() if value.get('kind', '').upper() == 'FIELD']
        label = f"字段{fields.index(node['field_id']) + 1}" if node['field_id'] in fields else '未知字段'
        return field.get('name', label)
    for key in ('const_int', 'const_bool'):
        if key in node:
            return str(node[key])
    operators = dict(EQ='=', NE='≠', AND='且', OR='或', NOT='非', IMPLIES='蕴含',
                     ULE='≤（无符号）', ADD='+', SUB='−', BAND='按位与')
    operator = operators.get(node.get('op'))
    args = node.get('args')
    if operator is None or not isinstance(args, list):
        return '不支持表达式：见原文'
    values = [predicate_text(arg, catalog, depth + 1) for arg in args]
    return '(' + (f' {operator} '.join(values) if len(values) != 1 else operator + ' ' + values[0]) + ')'

def invariant_rows(raw, validation, paths, summary):
    """按原始序号关联独立校验与路径结果，坏项和无路径项仍保留。"""
    rows = []
    checked = {item['invariant_index']: item for item in validation.get('invariant_results', [])}
    summaries = {item['invariant_index']: item for item in (summary or {}).get('invariants', [])}
    original = raw.get('invariants', [])
    if not isinstance(original, list):
        return rows
    for ordinal, invariant in enumerate(original):
        check = checked.get(ordinal, {}).get('validation', validation)
        selected = [item for item in (paths or []) if item.get('invariant_index') == ordinal]
        if len(original) == 1 and not selected:
            selected = paths or []
        result = summaries.get(ordinal, summary or {})
        if not check.get('accepted'):
            stage = '未执行：不变量校验被拒绝'
        elif not selected:
            stage = '未执行：没有该不变量的路径产物'
        else:
            counts = Counter(item.get('result', {}).get('result', 'Unknown') for item in selected)
            stage = f"路径记录 {len(selected)}；SAT {counts['SAT']} / UNSAT {counts['UNSAT']} / Unknown {counts['Unknown']}"
        reasons = [item.get('result', {}).get('reason') for item in selected if item.get('result', {}).get('reason')]
        rows.append(dict(number=f'INV-{ordinal + 1:03}', invariant_index=ordinal,
                         invariant_id=invariant.get('invariant_id') if isinstance(invariant, dict) else None, raw=invariant,
                         validation=check, path_results=selected, path_summary=result,
                         path_stage=stage, conclusion=conclusion(result) if check.get('accepted') else 'Unknown：校验被拒绝',
                         reasons=list(dict.fromkeys(reasons)) or [explanation(check) if not check.get('accepted') else result.get('interpretation', '路径或初值、实例证据不足')]))
    return rows


def group_details(kind, number, members, report_dir, evidence_dir):
    """共享请求只加载一次，保留组内原始候选 ID 和逐不变量证据。"""
    item = members[0]
    identifier = item.get('request_id') or item.get('candidate_id') or item.get('candidate', {}).get('candidate_id', '')
    if not identifier or Path(identifier).name != identifier:
        identifier = '__no_request__'
    folder = evidence_dir / 'requests' / identifier
    request = load_optional(folder / 'input.json') or {}
    review = folder / 'review'
    raw = load_optional(review / 'llm_output.json') or {}
    request = request if isinstance(request, dict) else {}
    raw = raw if isinstance(raw, dict) else {}
    validation = load_optional(review / 'validation.json') or item.get('validation', {}).get('validation', {})
    validation = validation if isinstance(validation, dict) else {}
    paths = load_optional(folder / 'path-results.json')
    summary = load_optional(folder / 'path-summary.json')
    catalog = request.get('entity_catalog', {})
    resource = catalog.get(request.get('resource_id'), {}).get('name') or item.get('static', {}).get('symbol') or ('生命周期候选/场景' if kind == 'RQ2' else '资源未命名')
    functions = [entity['name'] for entity in catalog.values() if entity.get('kind', '').upper() == 'FUNCTION' and entity.get('name')]
    sources = []
    for entity in catalog.values():
        if entity.get('kind', '').upper() == 'SOURCE_LOCATION' and entity.get('file'):
            path = Path(entity['file'])
            if not path.is_absolute():
                path = evidence_dir / path
            sources.append(dict(file=relative_path(path, report_dir), line=entity.get('line')))
    if not sources and item.get('static', {}).get('source'):
        path = Path(item['static']['source'])
        sources.append(dict(file=relative_path(path if path.is_absolute() else evidence_dir / path, report_dir), line=item['static'].get('line')))
    files = {}
    for label, path in [('请求', folder / 'input.json'), ('模型原文', review / 'llm_output.json'),
                        ('校验', review / 'validation.json'), ('路径明细', folder / 'path-results.json'),
                        ('路径汇总', folder / 'path-summary.json')]:
        if path.is_file():
            files[label] = relative_path(path, report_dir)
    outcomes = [member.get('validation', {}) for member in members]
    reasons = list(dict.fromkeys(explanation(value) for value in outcomes))
    unknowns = []
    for member in members:
        static = member.get('static', {})
        if static.get('cpu_relation') == 'SAME_CPU_REQUIRED_NOT_PROVEN':
            unknowns.append(REASONS[static['cpu_relation']])
        if static.get('nesting') == 'UNKNOWN':
            unknowns.append('中断嵌套关系尚未证明')
    invariants = invariant_rows(raw, validation, paths, summary)
    for row in invariants:
        row['predicate_text'] = predicate_text(row['raw'].get('predicate_ast'), catalog) if isinstance(row['raw'], dict) else '不合规不变量：见原文'
        row['raw_json_pointer'] = '/invariants/' + str(row['invariant_index'])
    stage = path_stage(paths, summary)
    if kind != 'RQ3':
        stage = dict(status='NOT_APPLICABLE', text='本类检测使用检测结果，不执行 Q3 不变量路径流程', counts={})
    elif stage['status'] == 'NOT_RUN':
        if not validation.get('accepted'):
            stage['text'] = '未执行：' + (REASONS.get(validation.get('code'), '响应未通过校验') if raw else '没有可用模型响应')
    return dict(number=f'{kind.replace("RQ", "Q")}-{number:03}', kind=kind,
                resource=resource, functions=list(dict.fromkeys(functions)),
                candidate_count=len(members), candidates=members, request_id=item.get('request_id'),
                conclusion=list(dict.fromkeys(conclusion(value) for value in outcomes)),
                reasons=reasons, evidence_gaps=list(dict.fromkeys(unknowns)),
                model_status='已返回响应' if raw else '没有可用模型正文',
                invariant_count=len(invariants), invariants=invariants,
                model_validation=validation, model_uncertainties=raw.get('uncertainties', []),
                path_stage=stage,
                sources=list({(entry['file'], entry['line']): entry for entry in sources}.values()),
                files=files)


def write_reports(report, output, evidence_dir=None):
    """写可移动的报告视图；原始输入、模型原文与历史机器报告保持原样。"""
    output = Path(output).resolve()
    evidence_dir = Path(evidence_dir or output).resolve()
    output.mkdir(parents=True, exist_ok=True)
    groups = []
    for kind, records in report['results'].items():
        grouped = {}
        for ordinal, item in enumerate(records):
            key = item.get('request_id') if kind == 'RQ3' else None
            grouped.setdefault(key or f'candidate-{ordinal}', []).append(item)
        groups.extend(group_details(kind, n, items, output, evidence_dir)
                      for n, items in enumerate(grouped.values(), 1))
    view = dict(schema_version=1, path_base='REPORT_DIRECTORY', analysis_run_id=report['analysis_run_id'],
                scope=report.get('scope'), confirmation_status='NOT_ESTABLISHED_BY_THIS_REPORT',
                groups=groups, report_file=relative_path(evidence_dir / 'report.json', output))
    atomic_json(output / 'evidence-index.json', portable_value(view, output))
    portable = portable_value(rebase_report(report, evidence_dir), output)
    portable['path_base'] = 'REPORT_DIRECTORY'
    atomic_json(output / 'report-view.json', portable)
    lines = ['# 漏洞候选复核报告', '',
             '**本报告不自动确认漏洞。** SAT 表示有限模型候选；UNSAT 只排除所列有限场景；Unknown 保留候选。', '',
             '| 检测类别 | 静态候选/场景记录 | 复核组 | 模型不变量 | 有限 SAT | 有限 UNSAT | 保留待定 | 其他有限排除 |',
             '| --- | ---: | ---: | ---: | ---: | ---: | ---: | ---: |']
    for kind, records in report['results'].items():
        selected = [group for group in groups if group['kind'] == kind]
        statuses = Counter(item['validation'].get('result') for item in records)
        excluded = sum(item['validation'].get('retain_candidate') is False and item['validation'].get('result') != 'UNSAT' for item in records)
        pending = sum(item['validation'].get('retain_candidate') is not False and item['validation'].get('result') not in ('SAT', 'UNSAT') for item in records)
        lines.append(f"| {kind} | {len(records)} | {len(selected)} | {sum(group['invariant_count'] for group in selected)} | {statuses['SAT']} | {statuses['UNSAT']} | {pending} | {excluded} |")
    lines.extend(['', '计数按原始记录统计；共享请求只展示一次。模型不变量数量与静态候选数量分别统计。'])
    resolved = Counter(item['result'] for records in report['results'].values() for row in records
                       for item in row.get('resolved_subobligations', []))
    if resolved:
        lines.extend(['', '已解决或已分类的局部义务（不等于关闭全局候选）：', '',
                      '| 局部结果 | 条数 |', '| --- | ---: |'])
        lines.extend(f'| {cell(status)} | {count} |' for status, count in sorted(resolved.items()))
    flow_review = report.get('resource_flow_review', {})
    if flow_review:
        lines.extend(['', '资源图来源与地址用途核对（不代表 CPU 实例或生命周期已证明）：', '',
                      '| 资源 | 已连通/列出访问 | 受限地址用途已闭合 |', '| --- | ---: | --- |'])
        lines.extend(f"| {cell(item['symbol'])} | {item['connected_accesses']}/{item['access_count']} | {'是' if item['address_uses_closed_in_declared_model'] else '否'} |" for item in flow_review['resources'])
        lines.append('仅使用实际地址传播边；结构字段边不计为来源证明。已知地址发布不会单独判为漏洞或自动造成 Unknown。')
    if flow_review.get('static_slot_origins'):
        lines.extend(['', '静态共享槽位来源上界（保留 NULL，不认证当前写入、动态代次或生命周期）：', '', '| 槽位 | 读取站点 | 来源集合 | 指向对象用途 |', '| --- | ---: | --- | --- |'])
        lines.extend(f"| {cell(item['symbol'])} | {len(item['reads'])} | {cell(item['result'])} | {cell(item['pointee_use_review']['result'])} |" for item in flow_review['static_slot_origins'])
    phase = report.get('aperfmperf_hybrid_phase')
    if phase:
        lines.extend(['', 'arch_cpu_scale 初始化、条件分配代次与 CPU 选择器见' +
                      link('阶段证据', relative_path(evidence_dir / phase['file'], output)) + '。'])
    lines.extend(['', '## 复核组', '', '| 编号 | 资源与函数 | 记录数 | 路径阶段 | 最终结论 |', '| --- | --- | ---: | --- | --- |'])
    for group in groups:
        title = group['resource'] + '；' + ' / '.join(group['functions'])
        lines.append(f"| [{group['number']}](#{group['number'].lower()}) | {cell(title)} | {group['candidate_count']} | {cell(group['path_stage']['text']) if group['kind'] == 'RQ3' else '见组内检测结果'} | {cell('；'.join(group['conclusion']))} |")
    for group in groups:
        lines.extend(['', f"<a id=\"{group['number'].lower()}\"></a>", '', f"## {group['number']}：{cell(group['resource'])}", '',
                      f"**结论：{cell('；'.join(group['conclusion']))}。** 共 {group['candidate_count']} 条候选/场景记录。", '',
                      f"涉及函数：{cell(' / '.join(group['functions']) or '见候选详情')}。", '',
                      '**原因与缺口：**', ''])
        lines.extend('- ' + cell(reason) for reason in group['reasons'] + group['evidence_gaps'])
        if group['model_validation']:
            checked = group['model_validation']
            lines.extend(['', '**模型校验：**' + ('通过或部分通过' if checked.get('accepted') else '未接受') + f"（{cell(checked.get('code', 'UNKNOWN'))}）。"])
        if group['kind'] == 'RQ3':
            lines.extend(['', f"**模型与验证阶段：**{group['model_status']}；原始不变量 {group['invariant_count']} 条；{cell(group['path_stage']['text'])}。", ''])
            if group['invariants']:
                lines.extend(['| 不变量 | 原始主张/谓词 | 校验 | 路径验证 | 结论与原因 |', '| --- | --- | --- | --- | --- |'])
                for row in group['invariants']:
                    claim = row['predicate_text']
                    checked = '通过' if row['validation'].get('accepted') else explanation(row['validation'])
                    lines.append(f"| {row['number']} | {cell(claim)} | {cell(checked)} | {cell(row['path_stage'])} | {cell(row['conclusion'] + '；' + '；'.join(row['reasons']))} |")
            else:
                lines.append('没有可逐项列出的模型不变量；未执行路径验证时不生成或推测 SAT/UNSAT。')
            if group['model_uncertainties']:
                lines.extend(['', '<details><summary>模型不确定性说明（模型意见，未经独立证实）</summary>', ''])
                lines.extend('- ' + cell(text) for text in group['model_uncertainties'])
                lines.extend(['', '</details>'])
        lines.extend(['', '**证据：** ' + (' · '.join(link(label, path) for label, path in group['files'].items()) or '没有请求级证据文件。')])
        if group['sources']:
            lines.extend(['', '<details><summary>源码位置</summary>', ''])
            lines.extend(f"- {link(entry['file'], entry['file'])}：{entry['line']}" for entry in group['sources'])
            lines.extend(['', '</details>'])
        lines.extend(['', '<details><summary>原始候选身份与结果</summary>', '', '| 短编号 | 完整候选 ID | 检测结果 |', '| --- | --- | --- |'])
        for n, member in enumerate(group['candidates'], 1):
            lines.append(f"| {group['number']}-C{n:03} | {cell(member.get('candidate_id') or member.get('candidate', {}).get('candidate_id') or member.get('scenario', {}).get('scenario_id', '未提供场景 ID'))} | {cell(member['validation'].get('result', 'Unknown'))} |")
        lines.extend(['', '</details>'])
    evidence_artifacts = report.get('analysis_evidence', {})
    if evidence_artifacts:
        lines.extend(['', '## 传播与验证义务', ''])
        for label, key in [('资源传播图', 'resource_graph_file'), ('函数摘要', 'summaries_file'),
                           ('双层切片索引', 'slices_file'), ('逐项验证义务', 'obligations_file'), ('覆盖缺口', 'coverage_file')]:
            if evidence_artifacts.get(key):
                path = Path(evidence_artifacts[key])
                if not path.is_absolute():
                    path = evidence_dir / path
                lines.append(link(label, relative_path(path, output)))
    protocol = report.get('seqcount_protocol_evidence', {})
    if protocol.get('status') == 'CONDITIONAL_PROTOCOL_PROOF':
        lines.extend(['', '## 条件性协议证据', '', f"seqcount 有限协议结果：{cell(protocol.get('proof_result'))}。该结果不替代各候选的结论。", '',
                      '适用假设：' + cell(json.dumps(protocol.get('assumptions', []), ensure_ascii=False)), '',
                      '剩余缺口：' + cell(json.dumps(protocol.get('remaining_unknowns', []), ensure_ascii=False))])
        path = evidence_dir / 'contexts/seqcount-protocol.json'
        if path.is_file():
            lines.extend(['', link('完整协议证据', relative_path(path, output))])
        boundary = protocol.get('accepted_attempt_boundary')
        if boundary:
            transactions = boundary['min_positive_complete_transactions_for_equal_sequence']
            lines.extend(['', f'在串行完整事务模型中，首次完整回绕需要 {transactions:,} 次事务。'
                          '一次实际读尝试内的事务数上界仍待证明。'])
        extension = protocol.get('multi_transaction_proof', {})
        if extension.get('status') == 'CONDITIONAL_INDUCTIVE_PROTOCOL_PROOF':
            lines.extend(['', '串行多事务归纳：各归纳义务 UNSAT；适用于声明的完整写事务与丢弃失败读尝试。', '',
                          '回绕仍待证明：一次成功读尝试内序列增量须小于 ' + cell(extension['no_wrap_bound']['exclusive_limit']) +
                          '；当前尚未建立目标内核满足此界的证据。写者串行化、实例和内存序假设继续保留。'])
    lines.extend(['', '## 覆盖与追溯', '',
                  f"上下文诊断 {len(report.get('context_diagnostics', []))} 条；生命周期诊断 {len(report.get('lifetime_diagnostics', []))} 条。", '',
                  link('逐组逐不变量证据索引', 'evidence-index.json') + ' · ' + link('相对路径机器视图', 'report-view.json') + ' · ' + link('原始机器报告', relative_path(evidence_dir / 'report.json', output)), '',
                  '路径以本报告目录为基准。迁移时保留报告、证据和源码之间的相对目录布局；模型原文和历史证据中的路径保持原样。', '',
                  f"分析批次：`{report['analysis_run_id']}`", ''])
    (output / 'report.md').write_text('\n'.join(lines))
    return view
