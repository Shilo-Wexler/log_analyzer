from checks import suspicion_checks
from reader import load_network_log
from collections import Counter
from config import *

stats = {
    'total_logs': 0,
    'total_suspicious': 0,
    'EXTERNAL_IP': 0,
    'SENSITIVE_PORT': 0,
    'LARGE_PACKET': 0,
    'NIGHT_ACTIVITY': 0,
    'FREQUENT_ACCESS': 0,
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
    ip_counter = Counter()
    for log in log_stream:
        ip = log[SOURCE_IP_INDEX]
        ip_counter[ip] += 1
        suspicions = get_log_suspicion(log)
        update_stats(suspicions)
        if suspicions:
            if ip not in suspicions_dict:
                suspicions_dict[ip] = []
            for suspicion in suspicions:
                if suspicion not in suspicions_dict[ip]:
                    suspicions_dict[ip].append(suspicion)
    for ip, count in ip_counter.items():
        if count > FREQUENT_ACCESS:
            if ip not in suspicions_dict:
                suspicions_dict[ip] = []
            if 'FREQUENT_ACCESS' not in suspicions_dict[ip]:
                suspicions_dict[ip].append('FREQUENT_ACCESS')
            stats['FREQUENT_ACCESS'] = stats.get('FREQUENT_ACCESS', 0) + 1
    return suspicions_dict

