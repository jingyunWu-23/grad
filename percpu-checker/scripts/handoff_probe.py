#!/usr/bin/env python3
"""按目标配置编译驱动/无线内部头文件，生成 IDR 与工作字段的源绑定布局模型。"""
import argparse
import json
from pathlib import Path
import subprocess

from percpu.handoff_model import PROBES, create_model, source_snapshot
from percpu.replay import analyzer_snapshot, command_arguments, digest_file, load_commands, replay_arguments


def main():
    """两份独立探针复用各自真实编译参数，不能用宿主 ABI 或手填偏移替代。"""
    parser = argparse.ArgumentParser()
    for name in ('source', 'database', 'config', 'owner-model', 'output'):
        parser.add_argument('--' + name, type=Path, required=True)
    parser.add_argument('--scanner', type=Path, default=Path('build/percpu-check'))
    args = parser.parse_args()
    args.output.mkdir(parents=True, exist_ok=False)
    project = Path(__file__).resolve().parents[1]
    before = source_snapshot(args.source)
    snapshot = analyzer_snapshot(project, args.scanner)
    config_hash = digest_file(args.config)
    database_hash = digest_file(args.database)
    commands = load_commands(args.database)
    probes = []
    specs = [('adapter', 'drivers/net/ethernet/intel/e1000e/netdev.c', 'e1000.h', 'e1000_adapter', ('tx_hwtstamp_skb', 'tx_hwtstamp_work')),
             ('idr', 'net/mac80211/tx.c', 'ieee80211_i.h', 'ieee80211_local', ('ack_status_frames', 'ack_status_lock'))]
    for family, relative, header, structure, fields in specs:
        matches = [entry for entry in commands if Path(entry['file']).resolve() == (args.source / relative).resolve()]
        if len(matches) != 1:
            raise ValueError('HANDOFF_PROBE_COMPILE_COMMAND_NOT_UNIQUE:' + relative)
        original = matches[0]
        source = args.output.resolve() / (family + '.c')
        text = '#include "' + header + '"\n'
        for name, field in zip(PROBES[family], fields):
            text += f'unsigned long {name}(void);\n'
            text += f'/* 用实际目标结构获取偏移，不从汇编数字猜测字段。 */\nunsigned long {name}(void) {{\n    return __builtin_offsetof(struct {structure}, {field});\n}}\n'
        if family == 'adapter':
            text += 'unsigned long checker_work_func_offset(void);\n'
            text += '/* 工作函数指针字段也绑定目标布局。 */\nunsigned long checker_work_func_offset(void) {\n    return __builtin_offsetof(struct work_struct, func);\n}\n'
        if family == 'idr':
            text += 'unsigned long checker_skb_cb_offset(void);\nunsigned long checker_skb_cb_offset(void) {\n    return __builtin_offsetof(struct sk_buff, cb);\n}\n'
            for field, value in [('idr', 1), ('id', 8191)]:
                member = 'status_data_idr' if field == 'idr' else 'status_data'
                for index in range(8):
                    name = f'checker_status_{field}_byte_{index}'
                    text += f'unsigned long {name}(void);\nunsigned long {name}(void) {{\n    struct ieee80211_tx_info info = {{ .{member} = {value} }};\n    return ((unsigned char *)&info)[{index}];\n}}\n'
        source.write_text(text)
        ir = source.with_suffix('.bc')
        raw = source.with_suffix('.jsonl')
        arguments = [str(source) if value == original['file'] else value for value in command_arguments(original)]
        arguments.append('-I' + str((args.source / relative).parent.resolve()))
        command = replay_arguments(dict(arguments=arguments), ir)
        result = subprocess.run(command, cwd=original['directory'], capture_output=True, text=True)
        source.with_suffix('.log').write_text(result.stdout + result.stderr)
        if result.returncode:
            raise ValueError('HANDOFF_PROBE_COMPILE_FAILED:' + str(source.with_suffix('.log')))
        with raw.open('w') as output:
            subprocess.run([str(args.scanner.resolve()), str(ir), '--context-sync', '--lifetime-traces'], stdout=output, check=True)
        probes.append(dict(family=family, source=str(source), ir=str(ir), raw=str(raw)))
    owner = json.loads(args.owner_model.read_text())
    model = create_model(owner, config_hash, probes)
    assert before == source_snapshot(args.source)
    assert config_hash == digest_file(args.config) and database_hash == digest_file(args.database)
    assert snapshot == analyzer_snapshot(project, args.scanner)
    (args.output / 'handoff-model.json').write_text(json.dumps(model, ensure_ascii=False, indent=2) + '\n')
    print(json.dumps(model['offsets']))


if __name__ == '__main__':
    main()
