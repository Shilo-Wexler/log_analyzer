from checks import suspicion_checks
from reader import load_network_log
from config import *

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


def analyze_log(filepath: str)->dict[str, list[str]]:
    suspicions_dict = {}
    log_stream = load_network_log(filepath)
    for log in log_stream:
        suspicions = get_log_suspicion(log)
        update_stats(suspicions)
        if suspicions:
            ip = log[SOURCE_IP_INDEX]
            if ip not in suspicions_dict:
                suspicions_dict[ip] = []
            for suspicion in suspicions:
                if suspicion not in suspicions_dict[ip]:
                    suspicions_dict[ip].append(suspicion)
    return suspicions_dict

