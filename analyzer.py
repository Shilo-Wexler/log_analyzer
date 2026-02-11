from checks import *


def is_external_source_ip(log: list[str])->bool:
    ip = log[SOURCE_IP_INDEX]
    return not ip.startswith(INTERNAL_IP_PREFIXES)


def is_external_dest_ip(log: list[str])->bool:
    ip = log[DEST_IP_INDEX]
    return not ip.startswith(INTERNAL_IP_PREFIXES)


def is_night_activity(log: list[str])->bool:
    timestamp_str = log[TIMESTAMP_INDEX]
    hour = int(timestamp_str.split(" ")[1].split(":")[0])
    return 0 <= hour <= 6


def is_sensitive_port(log: list[str])->bool:
    return log[PORT_INDEX] in SENSITIVE_PORTS


def is_large_packet(log: list[str])->bool:
    return int(log[SIZE_INDEX]) > LARGE_PACKET


def tag_traffic_size(data: list[list])->list[list]:
    return [log + ["LARGE"] if is_large_packet(log) else log + ["NORMAL"] for log in data ]


def count_requests_per_ip(data: list[list])->dict[str, int]:
    all_ips = [log[SOURCE_IP_INDEX] for log in data]
    return {ip: all_ips.count(ip) for ip in set(all_ips)}


def map_port_to_protocol(data: list[list])->dict[int, str]:
    return {int(log[PORT_INDEX]) :log[PROTOCOL_INDEX] for log in data}


def get_sensitive_port_traffic(data: list[list])->list[list]:
    return [log for log in data if is_sensitive_port(log)]


def get_large_packet_traffic(data: list[list])->list[list]:
    return [log for log in data if is_large_packet(log)]


def get_external_source_ips(data: list[list])->list[str]:
    return [log[SOURCE_IP_INDEX] for log in data if is_external_source_ip(log)]


def get_suspicions_per_ip(data: list[list])->dict[str, list[str]]:
    suspicions_ips = {}
    for log in data:
        ip = log[SOURCE_IP_INDEX]
        if ip not in suspicions_ips:
            suspicions_ips[ip] = set()
        if is_external_source_ip(log):
            suspicions_ips[ip].add('EXTERNAL_IP')
        if is_sensitive_port(log):
            suspicions_ips[ip].add('SENSITIVE_PORT')
        if is_large_packet(log):
            suspicions_ips[ip].add('LARGE_PACKET')
        if is_night_activity(log):
            suspicions_ips[ip].add('NIGHT_ACTIVITY')
    return {ip:list(suspicions) for ip, suspicions in suspicions_ips.items() if suspicions}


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

def get_suspicion_log(log: list)->list[str]:
    return list(filter(lambda name: suspicion_checks[name](log), suspicion_checks))
def analyze_all_logs(data: list[list])->list[list[str]]:
    return list(map(get_suspicion_log, data))