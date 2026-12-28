"""生成带逐文件校验的代码交付包；外部内核及证据只按显式路径记录摘要。"""
from pathlib import Path, PurePosixPath
import gzip
import hashlib
import io
import json
import os
import platform
import tarfile

from percpu.replay import digest_file
from percpu.model_interface import strict_json

FOLDERS = ('scripts', 'include', 'tools', 'tests', 'configs', 'schemas', 'docs')
FILES = ('AGENTS.md', 'README.md', 'CMakeLists.txt', 'requirements.txt', '.clang-format', '.gitignore', '.env.example', 'scaffold.py')
MANIFEST = 'CODE_MANIFEST.json'


def safe_name(name):
    """仅允许规范相对路径，拒绝穿越、反斜杠及归档内同名覆盖。"""
    value = PurePosixPath(name)
    return bool(name) and not value.is_absolute() and '\\' not in name and str(value) == name and not set(value.parts) & {'..', '.'}


def source_files(root):
    """收集真实代码及夹具，排除缓存、版本控制、构建产物与运行结果。"""
    root = Path(root).resolve()
    selected = [root / name for name in FILES if (root / name).exists()]
    for folder in FOLDERS:
        for directory, names, files in os.walk(root / folder, followlinks=False):
            names[:] = sorted(name for name in names if name not in ('__pycache__', '.git', '.idea'))
            for name in names:
                if (Path(directory) / name).is_symlink():
                    raise ValueError('DELIVERY_SYMLINK_NOT_ALLOWED')
            # Git 忽略规则不会自动作用于 tar；显式排除本地凭据和私有配置。
            selected.extend(Path(directory) / name for name in sorted(files)
                            if not name.endswith(('.pyc', '.o', '.bc'))
                            and not (name == '.env' or name.startswith('.env.') and name != '.env.example')
                            and name != 'llm.local.json')
    for path in selected:
        if path.is_symlink() or not path.resolve().is_relative_to(root) or not path.is_file():
            raise ValueError('DELIVERY_NONREGULAR_SOURCE')
    return sorted(set(selected))


def create_package(root, output, external_inputs=()):
    """逐文件冻结内容后打包，失败保留原输出；不复制数十 GB 的历史结果。"""
    root = Path(root).resolve()
    output = Path(output).resolve()
    if output.exists():
        raise ValueError('DELIVERY_OUTPUT_EXISTS')
    sources = source_files(root)
    if output.is_relative_to(root) and output.relative_to(root).parts[0] in FOLDERS:
        raise ValueError('DELIVERY_OUTPUT_INSIDE_SOURCE')
    records = {}
    for path in sources:
        name = path.relative_to(root).as_posix()
        if not safe_name(name):
            raise ValueError('DELIVERY_PATH_INVALID')
        records[name] = dict(sha256=digest_file(path), size=path.stat().st_size, mode=path.stat().st_mode & 0o777)
    external = {str(Path(path).resolve()): digest_file(path) for path in external_inputs}
    manifest = dict(schema_version=1, scope='CODE_AND_FIXTURES_ONLY_NO_EXPERIMENT_CLAIM',
                    files=records, external_input_sha256=external, python=platform.python_version())
    output.parent.mkdir(parents=True, exist_ok=True)
    temporary = output.with_name(output.name + '.partial')
    if temporary.exists():
        raise ValueError('DELIVERY_PARTIAL_EXISTS')
    try:
        with temporary.open('xb') as target:
            with gzip.GzipFile(filename='', mode='wb', fileobj=target, mtime=0) as compressed:
                with tarfile.open(fileobj=compressed, mode='w|') as archive:
                    contents = [(MANIFEST, json.dumps(manifest, ensure_ascii=False, sort_keys=True, indent=2).encode(), 0o644)]
                    for path in sources:
                        name = path.relative_to(root).as_posix()
                        data = path.read_bytes()
                        if hashlib.sha256(data).hexdigest() != records[name]['sha256']:
                            raise ValueError('DELIVERY_SOURCE_CHANGED')
                        contents.append((name, data, records[name]['mode']))
                    for name, data, mode in contents:
                        info = tarfile.TarInfo(name)
                        info.size = len(data)
                        info.mode = mode
                        info.mtime = 0
                        archive.addfile(info, io.BytesIO(data))
        if any(digest_file(path) != sha for path, sha in external.items()):
            raise ValueError('DELIVERY_EXTERNAL_INPUT_CHANGED')
        verify_package(temporary)
        temporary.replace(output)
    except BaseException:
        temporary.unlink(missing_ok=True)
        raise
    return dict(path=str(output), sha256=digest_file(output), source_files=len(records), external_inputs=len(external))


def verify_package(path, check_external=False):
    """不解压执行归档；校验全部成员与大小，显式选择时才检查外部本机文件。"""
    with tarfile.open(path, mode='r:gz') as archive:
        members = archive.getmembers()
        names = [item.name for item in members]
        if len(names) != len(set(names)) or MANIFEST not in names or any(not safe_name(name) for name in names):
            raise ValueError('DELIVERY_ARCHIVE_PATH_INVALID')
        if any(not item.isfile() for item in members):
            raise ValueError('DELIVERY_ARCHIVE_NONREGULAR')
        manifest_member = archive.getmember(MANIFEST)
        if manifest_member.size > 16 * 1024 * 1024:
            raise ValueError('DELIVERY_MANIFEST_TOO_LARGE')
        manifest = strict_json(archive.extractfile(manifest_member).read().decode())
        if manifest.get('schema_version') != 1 or set(names) != set(manifest['files']) | {MANIFEST}:
            raise ValueError('DELIVERY_MANIFEST_MEMBERS_MISMATCH')
        for item in members:
            if item.name == MANIFEST:
                continue
            expected = manifest['files'][item.name]
            with archive.extractfile(item) as stream:
                digest = hashlib.file_digest(stream, 'sha256').hexdigest()
            if digest != expected['sha256'] or item.size != expected['size']:
                raise ValueError('DELIVERY_MEMBER_HASH_MISMATCH:' + item.name)
    if check_external and any(digest_file(name) != sha for name, sha in manifest['external_input_sha256'].items()):
        raise ValueError('DELIVERY_EXTERNAL_INPUT_DRIFT')
    return dict(result='PASS', files=len(manifest['files']), scope=manifest['scope'],
                external_inputs_checked=check_external)
