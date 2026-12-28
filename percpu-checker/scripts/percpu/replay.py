"""编译数据库重放的身份与参数处理，供运行器和测试共用。"""
import hashlib
import json
import shlex
from pathlib import Path


def digest_file(path):
    """流式计算内容哈希，避免把大索引完整载入内存。"""
    with Path(path).open('rb') as stream:
        return hashlib.file_digest(stream, 'sha256').hexdigest()


def anchor_commands(commands, database):
    """相对工作目录以编译数据库所在目录为准，兼容历史绝对目录。"""
    base = Path(database).resolve().parent
    return [dict(command, directory=str(base / command['directory'])) for command in commands]


def load_commands(database):
    """读取可迁移编译数据库，保留相对于各命令工作目录的参数。"""
    return anchor_commands(json.loads(Path(database).read_text()), database)


def command_arguments(command):
    """兼容编译数据库的参数数组与 shell 命令文本，不执行命令替换。"""
    return list(command['arguments']) if 'arguments' in command else shlex.split(command['command'])


def command_key(command):
    # 完整参数参与身份；同源不同配置不能共享产物。
    """将目录、源码和完整参数纳入确定性身份，区分同源不同配置。"""
    payload = [str(Path(command['directory']).resolve()), command['file'],
               command_arguments(command)]
    return hashlib.sha256(json.dumps(payload, ensure_ascii=False).encode()).hexdigest()


def replay_arguments(command, output):
    """移除旧输出及依赖文件选项，生成独立 LLVM 输出而不改写原构建文件。"""
    result = []
    skip = False
    for argument in command_arguments(command):
        if skip:
            skip = False
            continue
        if argument in ('-o', '-MF', '-MT', '-MQ'):
            skip = True
            continue
        if argument.startswith('-Wp,-MMD,') or argument in ('-MD', '-MMD', '-MP'):
            continue
        result.append(argument)
    return result + ['-emit-llvm', '-o', str(output)]


def analyzer_snapshot(root, scanner):
    """绑定实现、模型配置、schema 和扫描器二进制，识别输入或工具漂移。"""
    paths = sorted(path for directory in ('include', 'tools', 'scripts', 'configs', 'schemas')
                   for path in (root / directory).rglob('*')
                   if path.is_file() and path.suffix in ('.h', '.cpp', '.py', '.json'))
    paths.append(root / 'requirements.txt')
    paths.append(root / '.clang-format')
    files = {str(path.relative_to(root)): digest_file(path) for path in paths}
    encoded = json.dumps(files, sort_keys=True).encode()
    return {'source_sha256': hashlib.sha256(encoded).hexdigest(),
            'files': files, 'scanner_sha256': digest_file(scanner)}


def test_snapshot(root):
    """绑定回归源码及夹具内容，防止沿用旧测试结果。"""
    return {str(path.relative_to(root)): digest_file(path)
            for path in sorted((root / 'tests').rglob('*'))
            if path.is_file() and path.suffix in ('.py', '.ll', '.cpp', '.c', '.json')}


def reference_inventory(commands, reference):
    """对照用户指定的命令基准列出遗漏和额外输入，不声称基准本身完整覆盖内核。"""
    import collections
    expected = {command_key(command): command for command in reference}
    actual = {command_key(command): command for command in commands}
    missing = [dict(command_id=key, source=str((Path(expected[key]['directory']) / expected[key]['file']).resolve()))
               for key in sorted(expected.keys() - actual.keys())]
    unexpected = sorted(actual.keys() - expected.keys())
    return dict(status='MATCH' if not missing and not unexpected else 'DIFFERENT',
                reference_unique_commands=len(expected), supplied_unique_commands=len(actual),
                reference_entries=len(reference), supplied_entries=len(commands),
                missing_commands=missing, unexpected_command_ids=unexpected,
                reference_source_suffixes=dict(collections.Counter(Path(item['file']).suffix for item in reference)),
                kernel_completeness='NOT_ESTABLISHED_BY_REFERENCE_COMPARISON')
