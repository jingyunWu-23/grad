"""独立实验的标签与消融统计接口；未标注、Unknown 和未发出记录不当作正确预测。"""
from collections import Counter

from percpu.identity import make_id


def candidate_rows(report):
    """生成带任务类型的稳定候选键，缺失静态身份时拒绝按行号猜测配对。"""
    rows = {}
    for task, items in report['results'].items():
        for item in items:
            identity = item.get('candidate_id') or item.get('candidate', {}).get('candidate_id') or item.get('scenario', {}).get('candidate_id')
            if not identity:
                scenario = item.get('scenario')
                if not scenario:
                    raise ValueError('EXPERIMENT_CANDIDATE_ID_MISSING')
                identity = make_id('EXPERIMENT_SCENARIO', scenario)
            key = task + ':' + identity
            # 同一候选的各场景总是带场景键，避免消融报告排序变化时错误配对。
            if item.get('scenario') is not None:
                key += ':' + make_id('SCENARIO', item['scenario'])
            if key in rows:
                raise ValueError('EXPERIMENT_DUPLICATE_CANDIDATE')
            rows[key] = item
    return rows


def label_template(report, report_sha256):
    """仅创建待人工填写的空标签，不以求解器结果自动赋予真伪。"""
    return dict(schema_version=1, report_sha256=report_sha256, truth_origin='HUMAN_REVIEW_REQUIRED',
                labels=[dict(candidate_key=key, label='UNREVIEWED', reviewer='', evidence='')
                        for key in sorted(candidate_rows(report))])


def reviewed_precision(report, report_sha256, labels):
    """标签必须逐候选绑定本报告；分母只含人工判定的保留候选 TP/FP。"""
    if labels.get('schema_version') != 1 or labels.get('report_sha256') != report_sha256:
        raise ValueError('EXPERIMENT_LABEL_REPORT_MISMATCH')
    if labels.get('truth_origin') not in ('HUMAN_REVIEW_REQUIRED', 'HUMAN_REVIEWED'):
        raise ValueError('EXPERIMENT_LABEL_ORIGIN_UNSUPPORTED')
    rows = candidate_rows(report)
    seen = set()
    counts = Counter()
    retained = Counter()
    for label in labels['labels']:
        key = label['candidate_key']
        if key not in rows or key in seen:
            raise ValueError('EXPERIMENT_LABEL_ID_INVALID')
        seen.add(key)
        kind = label['label']
        if kind not in ('TP', 'FP', 'UNKNOWN', 'UNREVIEWED'):
            raise ValueError('EXPERIMENT_LABEL_VALUE_INVALID')
        if kind != 'UNREVIEWED' and (not isinstance(label.get('reviewer'), str) or not label['reviewer'].strip()
                                    or not isinstance(label.get('evidence'), str) or not label['evidence'].strip()):
            raise ValueError('EXPERIMENT_HUMAN_EVIDENCE_REQUIRED')
        counts[kind] += 1
        validation = rows[key].get('validation', {})
        # 工具未明确排除的候选才进入告警精度；排除项另留标签用于后续复核。
        excluded = validation.get('retain_candidate') is False or validation.get('result', '').startswith('EXCLUDED') or validation.get('result') == 'UNSAT'
        if not excluded:
            retained[kind] += 1
    counts['UNREVIEWED'] += len(rows) - len(seen)
    for key in rows.keys() - seen:
        validation = rows[key].get('validation', {})
        excluded = validation.get('retain_candidate') is False or validation.get('result', '').startswith('EXCLUDED') or validation.get('result') == 'UNSAT'
        if not excluded:
            retained['UNREVIEWED'] += 1
    denominator = retained['TP'] + retained['FP']
    return dict(scope='RETAINED_CANDIDATES_WITH_EXPLICIT_HUMAN_TP_FP_LABELS', total_candidates=len(rows),
                labels=dict(counts), retained_labels=dict(retained), precision_denominator=denominator,
                candidate_precision=retained['TP'] / denominator if denominator else None,
                precision_status='COMPUTED_ON_REVIEWED_SUBSET' if denominator else 'NOT_COMPUTED_WITHOUT_TP_FP_LABELS',
                recall=None, recall_status='NOT_COMPUTED_WITHOUT_COMPLETE_INDEPENDENT_GROUND_TRUTH',
                confirmed_vulnerabilities_inferred_from_solver=False)


def compare_ablations(reports):
    """仅比较相同冻结输入和目标配置；未发出记录显式保留，不算作安全排除。"""
    if len(reports) < 2:
        raise ValueError('EXPERIMENT_AT_LEAST_TWO_VARIANTS_REQUIRED')
    signatures = {(report.get('input_index_sha256'), report.get('target_config_sha256')) for report in reports.values()}
    if len(signatures) != 1 or any(value is None for value in next(iter(signatures))):
        raise ValueError('EXPERIMENT_ABLATION_INPUT_MISMATCH')
    rows = {name: candidate_rows(report) for name, report in reports.items()}
    keys = set().union(*(items.keys() for items in rows.values()))
    compared = []
    for key in sorted(keys):
        values = {name: items[key]['validation']['result'] if key in items else 'NOT_EMITTED'
                  for name, items in rows.items()}
        compared.append(dict(candidate_key=key, results=values))
    return dict(scope='SAME_INPUT_CONFIG_CANDIDATE_STATUS_COMPARISON', candidates=compared,
                counts={name: dict(Counter(item['validation']['result'] for item in items.values())) for name, items in rows.items()},
                missing_records_mean_safe=False, precision_requires_independent_labels=True)
