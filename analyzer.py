from checks import *
from typing import Iterator, List

stats = {
    'total_logs': 0,
    'total_suspicious': 0,
    'EXTERNAL_IP': 0,
    'SENSITIVE_PORT': 0,
    'LARGE_PACKET': 0,
    'NIGHT_ACTIVITY': 0
}

def update_stats(suspicion_list: list[str])->None:
    global stats
    stats['total_logs'] += 1
    if suspicion_list:
        stats['total_suspicious'] += 1
        for suspicion in suspicion_list:
            stats[suspicion] += 1


def get_log_suspicion(log: list[str])->list[str]:
    return list(filter(lambda name: suspicion_checks[name](log), suspicion_checks))


def get_suspicious_stream(data_stream: Iterator[List])->Iterator[tuple[list,list[str]]]:
    for log in data_stream:
        suspicion = get_log_suspicion(log)
        if suspicion:
            yield log, suspicion


def count_suspicious_logs(suspicions: Iterator[tuple[list, list[str]]])->int:
    return sum(1 for _ in suspicions)



