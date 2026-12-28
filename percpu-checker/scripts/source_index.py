#!/usr/bin/env python3
"""建立词法源码清单；匹配可能来自未启用的预处理分支，不作为配置可达性证明。"""
import pathlib, re, json, sys, collections
src = pathlib.Path(sys.argv[1])
dest = pathlib.Path(sys.argv[2])
counts = collections.Counter()
files = 0
pattern = re.compile(r'\b((?:DEFINE|DECLARE)_PER_CPU[A-Z_]*|(?:devm_)?alloc_percpu|__alloc_percpu(?:_gfp)?|free_percpu|(?:this_cpu|raw_cpu|__this_cpu)_[a-zA-Z0-9_]+|per_cpu(?:_ptr)?|get_cpu_ptr|put_cpu_ptr)\s*\(')
with dest.open('w') as out:
    for p in sorted(src.rglob('*')):
        if p.suffix not in ('.c', '.h'):
            continue
        files += 1
        text = p.read_text(errors='replace')
  # Preserve line positions while removing comments and literals.
        text = re.sub(
            r'/\*.*?\*/|//[^\n]*|"(?:\\.|[^"\\])*"|\'(?:\\.|[^\'\\])*\'',
            lambda m:'\n'*m[0].count('\n')+' ',
            text,
            flags=re.S
        )
        for m in pattern.finditer(text):
            rel = str(p.relative_to(src))
            sub = rel.split('/')[0]
            counts[sub] += 1
            out.write(json.dumps(
                {
                    'kind':'source_candidate',
                    'file':rel,
                    'line':text.count('\n', 0, m.start())+1,
                    'api':m[1],
                    'subsystem':sub,
                    'status':'lexical_unverified'
                },
                ensure_ascii=False
            )+'\n')
print(json.dumps(
    {
        'source_files':files,
        'candidate_occurrences':sum(counts.values()),
        'subsystems':dict(counts),
        'note':'lexical inventory, not active configuration coverage or resolved resources'
    },
    ensure_ascii=False
))
