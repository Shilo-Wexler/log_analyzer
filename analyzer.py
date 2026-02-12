from checks import *
from typing import Iterator, List


def get_log_suspicion(log: list[str])->list[str]:
    return list(filter(lambda name: suspicion_checks[name](log), suspicion_checks))


def get_suspicious_stream(data_stream: Iterator[List])->Iterator[tuple[list,list[str]]]:
    for log in data_stream:
        suspicion = get_log_suspicion(log)
        if suspicion:
            yield log, suspicion


def count_suspicious_logs(suspicions: Iterator[tuple[list, list[str]]])->int:
    return sum(1 for _ in suspicions)

