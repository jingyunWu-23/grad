"""逐行读取和原子流式 JSON 输出，避免大报告额外展开为完整字符串。"""
import json
from pathlib import Path
import tempfile

from percpu.model_interface import strict_json


def iter_json_lines(path):
    """保持严格 JSON 校验，逐行释放原始文本，不同时保留整个文件及拆分副本。"""
    with Path(path).open(encoding='utf-8') as source:
        for line in source:
            if line.strip():
                yield strict_json(line)


def atomic_json(path, value):
    """完整写入临时文件后替换；序列化失败时旧报告保持完整，临时文件被清理。"""
    path = Path(path)
    path.parent.mkdir(parents=True, exist_ok=True)
    temporary = None
    try:
        with tempfile.NamedTemporaryFile(mode='w', encoding='utf-8', dir=path.parent,
                                         prefix='.' + path.name + '.', suffix='.tmp', delete=False) as output:
            temporary = Path(output.name)
            json.dump(value, output, ensure_ascii=False, indent=2)
            output.write('\n')
        temporary.replace(path)
    finally:
        if temporary is not None and temporary.exists():
            temporary.unlink()
