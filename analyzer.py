from checks import *
from typing import Iterator


def get_log_suspicion(log: list[str])->list[str]:
    return list(filter(lambda name: suspicion_checks[name](log), suspicion_checks))
def analyze_all_logs(data: Iterator[list])->Iterator[list[str]]:
    return map(get_log_suspicion, data)

def count_suspicious_logs(suspicions: Iterator[list[str]])->int:
    return sum(map(bool, suspicions))