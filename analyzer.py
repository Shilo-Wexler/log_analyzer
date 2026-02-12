from checks import *
from typing import Iterator

def tag_traffic_size(data: list[list])->list[list]:
    return [log + ["LARGE"] if suspicion_checks['LARGE_PACKET'](log) else log + ["NORMAL"] for log in data ]


def count_requests_per_ip(data: list[list])->dict[str, int]:
    all_ips = [log[SOURCE_IP_INDEX] for log in data]
    return {ip: all_ips.count(ip) for ip in set(all_ips)}


def map_port_to_protocol(data: list[list])->dict[int, str]:
    return {int(log[PORT_INDEX]) :log[PROTOCOL_INDEX] for log in data}


def get_sensitive_port_traffic(data: list[list])->list[list]:
    return [log for log in data if suspicion_checks['SENSITIVE_PORT'](log)]


def get_large_packet_traffic(data: list[list])->list[list]:
    return [log for log in data if suspicion_checks['LARGE_PACKET'](log)]


def get_external_source_ips(data: list[list])->list[str]:
    return [log[SOURCE_IP_INDEX] for log in data if suspicion_checks['EXTERNAL_IP'](log)]


def get_suspicions_per_ip(data: list[list])->dict[str, list[str]]:
    suspicions_ips = {}
    for log in data:
        ip = log[SOURCE_IP_INDEX]
        suspicions = get_log_suspicion(log)
        if suspicions:
            if ip not in suspicions_ips:
                suspicions_ips[ip] = set()
            suspicions_ips[ip].update(suspicions)
    return {ip:list(suspicions) for ip, suspicions in suspicions_ips.items()}


def get_highly_suspicions_ips(suspicions_dict: dict[str,list[str]])->dict[str,list[str]]:
    return {ip: suspicions for ip, suspicions in suspicions_dict.items() if len(suspicions) >2}

def extract_hours(data: list[list])->list[int]:
    return list(map(lambda log: int(log[TIMESTAMP_INDEX].split(" ")[1].split(":")[0]),data))

def convert_bytes_to_kb(byte_sizes: list[int])->list[float]:
    return list(map(lambda byte: byte / 1024, byte_sizes))

def filter_sensitive_port(data: list[list])->list[list]:
    return list(filter(lambda log: log[PORT_INDEX] in SENSITIVE_PORTS, data))
def filter_night_activity(data: list[list])->list[list]:
    return list(filter(lambda log: 0 <= int(log[TIMESTAMP_INDEX].split(" ")[1].split(":")[0]) <= 6, data))

def get_log_suspicion(log: list)->list[str]:
    return list(filter(lambda name: suspicion_checks[name](log), suspicion_checks))
def analyze_all_logs(data: Iterator[list])->Iterator[list[str]]:
    return map(get_log_suspicion, data)

def count_suspicious_logs(suspicions: Iterator[list[str]])->int:
    return sum(1 for sus in suspicions if sus)