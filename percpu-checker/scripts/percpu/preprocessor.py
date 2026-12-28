"""采集真实 Clang 展开 token 与拼写位置，双次快照不一致时保留未绑定状态。"""
import hashlib
import os
from pathlib import Path
import selectors
import subprocess
import time

from percpu.replay import digest_file, replay_arguments


def capture_tokens(command, timeout=60, byte_budget=16 * 1024 * 1024, focus_source=False,
                   stream_budget=256 * 1024 * 1024):
    """以原编译参数运行预处理，读取有界 stderr，超时或超预算终止子进程。"""
    arguments = replay_arguments(command, '/dev/null')
    arguments = [item for item in arguments if item not in ('-c', '-emit-llvm')]
    arguments += ['-fsyntax-only', '-Xclang', '-dump-tokens']
    data = bytearray()
    pending = bytearray()
    full_hash = hashlib.sha256()
    total_bytes = 0
    main = (Path(command['directory']) / command['file']).resolve()
    scope = 'MAIN_FILE_EXPANSION_POINTS' if focus_source else 'FULL_TOKEN_DUMP'
    selected_files = {}
    status = 'CAPTURED'
    try:
        process = subprocess.Popen(arguments, cwd=command['directory'], stdout=subprocess.DEVNULL,
                                   stderr=subprocess.PIPE)
    except OSError as error:
        return dict(status='FAILED', error=str(error), arguments=arguments, data=b'')
    deadline = time.monotonic() + timeout
    selector = selectors.DefaultSelector()
    try:
        selector.register(process.stderr, selectors.EVENT_READ)
        while selector.get_map():
            remaining = deadline - time.monotonic()
            if remaining <= 0:
                status = 'TIMEOUT'
                break
            for key, _ in selector.select(min(remaining, 0.1)):
                chunk = os.read(key.fileobj.fileno(), 65536)
                if not chunk:
                    selector.unregister(key.fileobj)
                    continue
                total_bytes += len(chunk)
                full_hash.update(chunk)
                if total_bytes > stream_budget:
                    status = 'STREAM_BUDGET'
                    break
                retained = chunk
                if focus_source:
                    pending.extend(chunk)
                    lines = pending.split(b'\n')
                    pending = bytearray(lines.pop())
                    retained = bytearray()
                    for line in lines:
                        if b'Loc=<' not in line:
                            continue
                        location = line.rsplit(b'Loc=<', 1)[1].split(b' <Spelling=', 1)[0].split(b'>', 1)[0]
                        try:
                            filename, _, _ = location.decode('utf-8').rsplit(':', 2)
                            if filename not in selected_files:
                                selected_files[filename] = (Path(command['directory']) / filename).resolve() == main
                        except (ValueError, UnicodeError):
                            continue
                        if selected_files[filename]:
                            retained.extend(line + b'\n')
                    if len(pending) > 1024 * 1024:
                        status = 'TOKEN_LINE_BUDGET'
                        break
                if len(data) + len(retained) > byte_budget:
                    status = 'BYTE_BUDGET'
                    break
                data.extend(retained)
            if status != 'CAPTURED':
                break
        if status != 'CAPTURED':
            process.kill()
        try:
            returncode = process.wait(timeout=max(0.1, deadline - time.monotonic()))
        except subprocess.TimeoutExpired:
            process.kill()
            returncode = process.wait()
            status = 'TIMEOUT'
        if returncode != 0 and status == 'CAPTURED':
            status = 'FAILED'
    finally:
        selector.close()
        process.stderr.close()
        if process.poll() is None:
            process.kill()
            process.wait()
    if focus_source and pending and status == 'CAPTURED':
        status = 'TOKEN_LINE_INCOMPLETE'
    return dict(status=status, returncode=returncode, arguments=arguments, data=bytes(data),
                full_sha256=full_hash.hexdigest(), stream_bytes=total_bytes, capture_scope=scope)


def token_locations(data, directory, source_root):
    """区分展开点与最终拼写点，内建 scratch token 或根外位置明确留下缺口。"""
    root = Path(source_root).resolve()
    records = []
    files = set()
    gaps = set()

    def location(text):
        """从右侧解析行列，避免文件名中的冒号破坏位置身份。"""
        try:
            name, line, column = text.rsplit(':', 2)
            path = Path(name)
            if name.startswith('<'):
                gaps.add('PREPROCESSOR_SYNTHETIC_SPELLING_LOCATION')
                return None
            if not path.is_absolute():
                path = Path(directory) / path
            path = path.resolve()
            if not path.is_relative_to(root):
                gaps.add('PREPROCESSOR_LOCATION_OUTSIDE_ROOT')
                return None
            files.add(path)
            return dict(file=path.relative_to(root).as_posix(), line=int(line), column=int(column))
        except (ValueError, OSError):
            gaps.add('PREPROCESSOR_LOCATION_UNPARSED')
            return None

    for text in data.decode('utf-8', errors='replace').splitlines():
        if 'Loc=<' not in text:
            continue
        token, raw = text.rsplit('Loc=<', 1)
        end = raw.rfind('>')
        if end < 0:
            gaps.add('PREPROCESSOR_LOCATION_UNPARSED')
            continue
        # Clang 某些版本把 StartOfLine/LeadingSpace 等标记输出在位置之后。
        raw = raw[:end + 1]
        if ' <Spelling=' not in raw:
            location(raw.rstrip('>'))
            continue
        expansion, spelling = raw.split(' <Spelling=', 1)
        expansion = location(expansion)
        spelling = location(spelling.rstrip('>'))
        if expansion and spelling:
            records.append(dict(expansion=expansion, spelling=spelling, token_dump=token.rstrip(),
                                scope='CLANG_EXPANDED_TOKEN_FINAL_SPELLING_NOT_FULL_MACRO_STACK'))
    hashes = {}
    for path in sorted(files):
        try:
            hashes[path.relative_to(root).as_posix()] = digest_file(path)
        except OSError:
            gaps.add('PREPROCESSOR_SOURCE_UNAVAILABLE')
    return dict(tokens=records, source_sha256=hashes, gaps=sorted(gaps))


def bind_capture(before, after, initial, final, command_id, ir_sha256, config_sha256):
    """仅当实际展开结果和涉及源码都一致时绑定到本次编译 IR。"""
    before_hash = before.get('full_sha256', hashlib.sha256(before['data']).hexdigest())
    after_hash = after.get('full_sha256', hashlib.sha256(after['data']).hexdigest())
    scope = before.get('capture_scope', 'FULL_TOKEN_DUMP')
    equal = (before['status'] == after['status'] == 'CAPTURED' and before_hash == after_hash and
             scope == after.get('capture_scope', 'FULL_TOKEN_DUMP') and
             before['data'] == after['data'] and initial['source_sha256'] == final['source_sha256'])
    scope_gaps = {'HEADER_EXPANSION_POINTS_NOT_CAPTURED'} if scope == 'MAIN_FILE_EXPANSION_POINTS' else set()
    return dict(schema_version=1, model='CLANG_TOKEN_EXPANSION_V1',
                status='BOUND_TO_REPLAY_IR' if equal else 'PREPROCESSOR_SNAPSHOT_UNBOUND',
                command_id=command_id, ir_sha256=ir_sha256, config_sha256=config_sha256,
                before_status=before['status'], after_status=after['status'],
                before_sha256=before_hash, after_sha256=after_hash, capture_scope=scope,
                before_stream_bytes=before.get('stream_bytes'), after_stream_bytes=after.get('stream_bytes'),
                source_sha256=initial['source_sha256'], tokens=initial['tokens'] if equal else [],
                gaps=sorted(set(initial['gaps'] + final['gaps']) | scope_gaps | (set() if equal else {'PREPROCESSOR_SNAPSHOT_UNBOUND'})),
                capture_command=before['arguments'])
