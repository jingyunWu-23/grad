#!/usr/bin/env python3
"""检查每行一条语句及基础空白格式，跳过字符串、注释和 for 头部。"""
import ast
import io
from pathlib import Path
import re
import tokenize


CPP_TOKEN = re.compile(
    r'//[^\n]*|/\*.*?\*/|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'|[();]',
    re.DOTALL,
)


def python_issues(text):
    """用 AST 定位真实语句，避免误判内嵌 IR、SQL 和反例字符串。"""
    lines = text.splitlines()
    issues = set()
    for node in ast.walk(ast.parse(text)):
        if not isinstance(node, ast.stmt):
            continue
        line = lines[node.lineno - 1]
        column = len(line.encode()[:node.col_offset].decode())
        if line[:column].strip():
            issues.add((node.lineno, '语句须独占一行，展开内联控制体'))
    tokens = tokenize.generate_tokens(io.StringIO(text).readline)
    for token in tokens:
        if token.type == tokenize.OP and token.string == ';':
            issues.add((token.start[0], 'Python 语句不使用分号拼接'))
    return issues


def cpp_issues(text):
    """C/C++ 忽略字符串/注释及括号中的 for 分号，检查同行连续语句。"""
    issues = set()
    counts = {}
    depth = 0
    for token in CPP_TOKEN.finditer(text):
        value = token.group()
        if value == '(':
            depth += 1
        elif value == ')':
            depth -= 1
        elif value == ';' and depth == 0:
            line = text.count('\n', 0, token.start()) + 1
            counts[line] = counts.get(line, 0) + 1
            if counts[line] > 1:
                issues.add((line, 'C/C++ 语句须逐行书写'))
    return issues


def comment_issues(text, python=True):
    """正式 Python 模块与命名函数需中文说明，C++ 模块需顶部中文职责注释。"""
    chinese = re.compile(r'[\u4e00-\u9fff]')
    if not python:
        first = text.splitlines()[0] if text.splitlines() else ''
        return set() if first.startswith('//') and chinese.search(first) else {(1, 'C++ 模块顶部须说明职责及边界')}
    issues = set()
    for node in ast.walk(ast.parse(text)):
        if isinstance(node, (ast.Module, ast.FunctionDef, ast.AsyncFunctionDef, ast.ClassDef)):
            documentation = ast.get_docstring(node)
            if not documentation or not chinese.search(documentation):
                issues.add((getattr(node, 'lineno', 1), '正式模块、类与命名函数须有必要中文说明'))
    return issues


def repository_issues(root):
    """覆盖项目代码与测试，历史结果目录中的旧快照不参与格式修改。"""
    issues = []
    files = [
        path
        for folder in ('scripts', 'tests', 'include', 'tools')
        for path in (root / folder).rglob('*')
        if path.is_file() and path.suffix in ('.py', '.h', '.cpp', '.c')
    ]
    if (root / 'scaffold.py').exists():
        files.append(root / 'scaffold.py')
    for path in sorted(files):
        text = path.read_text()
        found = python_issues(text) if path.suffix == '.py' else cpp_issues(text)
        relative = path.relative_to(root)
        if relative.parts[0] in ('scripts', 'include', 'tools') or relative.as_posix() == 'scaffold.py':
            found.update(comment_issues(text, path.suffix == '.py'))
        for number, line in enumerate(text.splitlines(), 1):
            if line.rstrip() != line:
                found.add((number, '移除行尾空白'))
            prefix = line[:len(line) - len(line.lstrip())]
            if '\t' in prefix:
                found.add((number, '缩进使用空格'))
        for number, reason in sorted(found):
            issues.append(f'{path.relative_to(root)}:{number}: {reason}')
    return issues


def main():
    """作为统一回归的前置检查，格式违规立即停止构建。"""
    root = Path(__file__).resolve().parents[1]
    issues = repository_issues(root)
    if issues:
        print('\n'.join(issues))
        return 1
    print('PASS: 每行一条语句、缩进及行尾空白检查')
    return 0


if __name__ == '__main__':
    raise SystemExit(main())
