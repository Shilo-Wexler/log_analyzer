from checks import suspicion_checks
from reader import load_network_log
from collections import Counter, defaultdict
from typing import Any, Dict, List,Set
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


def get_log_suspicion(log: list[str], hour: int, size: float)->list[str]:
    return list(filter(lambda name: suspicion_checks[name](log, hour, size), suspicion_checks))

def extract_hour(log: list[str])->int:
    timestamp = log[TIMESTAMP_INDEX]
    return int(timestamp[HOUR_START_INDEX: HOUR_END_INDEX])
def extract_packet_size(log: list[str])->float:
    size_str = log[SIZE_INDEX]
    return float(size_str)


def analyze_log(filepath: str)->tuple[dict[str, list[str]], dict[str, Any]]:
    packet_size, hours, ip_counter, suspicions_dict = [], [], Counter(), defaultdict(set)
    for log in load_network_log(filepath):
        ip = log[SOURCE_IP_INDEX]
        ip_counter[ip] += 1
        hours.append(extract_hour(log))
        packet_size.append(extract_packet_size(log))
        suspicions = get_log_suspicion(log, extract_hour(log), extract_packet_size(log))
        update_stats(suspicions)
        suspicions_dict[ip].update(suspicions)
    check_frequent_access(ip_counter, suspicions_dict)
    adv_stats = create_adv_dict(packet_size, hours)
    final_suspicions_dict = convert_suspicions_to_list(suspicions_dict)
    return final_suspicions_dict, adv_stats

def convert_suspicions_to_list(suspicions_dict: dict[str, set])->dict[str, List[str]]:
    return {ip: list(risks) for ip, risks in suspicions_dict.items()}

def check_frequent_access(ip_counter: Counter, suspicions_dict: dict)->None:
    for ip, count in ip_counter.items():
        if count > FREQUENT_ACCESS:
            suspicions_dict[ip].add('FREQUENT_ACCESS')
            stats['FREQUENT_ACCESS'] += 1



def create_adv_dict(packet_size: list[float], hours: list[int])->dict[str, Any]:
    adv_stats = {
        'confidence_interval': calculate_confidence_interval(packet_size),
        'linear_regression': linear_regression(hours, packet_size),
    }
    return adv_stats

