from checks import suspicion_checks
from reader import load_network_log
from collections import Counter
from typing import Any
from stats_utils import calculate_confidence_interval, linear_regression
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


def analyze_log(filepath: str)->tuple[dict[str, list[str]], dict[str, Any]]:
    ip_counter = Counter()
    suspicions_dict = {}
    packet_size = []
    hours = []
    log_stream = load_network_log(filepath)
    for log in log_stream:
        ip = log[SOURCE_IP_INDEX]
        ip_counter[ip] += 1
        hour = int(log[TIMESTAMP_INDEX][HOUR_START_INDEX:HOUR_END_INDEX])
        hours.append(hour)
        size = float(log[SIZE_INDEX])
        packet_size.append(size)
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
    adv_stats = {
        'confidence_interval': calculate_confidence_interval(packet_size),
        'linear_regression': linear_regression(hours, packet_size),
    }
    return suspicions_dict, adv_stats

