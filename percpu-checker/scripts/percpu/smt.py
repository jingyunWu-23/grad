"""RQ2/RQ3 共用的求解器调用与失败记录。"""
import subprocess


def solve(smtlib, solver):
    """调用受限求解器并区分 SAT、UNSAT、超时及错误，失败统一返回 Unknown。"""
    try:
        result = subprocess.run([str(solver)], input=smtlib, capture_output=True,
                                text=True, timeout=10)
    except (FileNotFoundError, subprocess.TimeoutExpired) as error:
        return {'result':'Unknown', 'reason':'SOLVER_UNAVAILABLE_OR_TIMEOUT: '+str(error)}
    if result.returncode:
        return {'result':'Unknown', 'reason':'SOLVER_ERROR: '+result.stderr}
    status, _, model = result.stdout.partition('\n')
    if status not in ('sat', 'unsat'):
        return {'result':'Unknown', 'reason':'SOLVER_UNKNOWN: '+model}
    return {'result':status.upper(), 'model':model}
