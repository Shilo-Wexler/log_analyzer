from config import *

def is_external_source_ip(log: list[str])->bool:
    ip = log[SOURCE_IP_INDEX]
    return not ip.startswith(INTERNAL_IP_PREFIXES)


def is_night_activity(log: list[str])->bool:
    timestamp_str = log[TIMESTAMP_INDEX]
    hour = int(timestamp_str.split(" ")[1].split(":")[0])
    return 0 <= hour <= 6

def is_sensitive_port(log: list[str])->bool:
    return log[PORT_INDEX] in SENSITIVE_PORTS

def is_large_packet(log: list[str])->bool:
    return int(log[SIZE_INDEX]) > LARGE_PACKET


def get_sensitive_port_traffic(data: list[list])->list[list]:
    return [log for log in data if is_sensitive_port(log)]


def get_large_packet_traffic(data: list[list])->list[list]:
    return [log for log in data if is_large_packet(log)]


def tag_traffic_size(data: list[list])->list[list]:
    return [log + ["LARGE"] if is_large_packet(log) else log + ["NORMAL"] for log in data ]


def count_requests_per_ip(data: list[list])->dict[str, int]:
    all_ips = [log[SOURCE_IP_INDEX] for log in data]
    return {ip: all_ips.count(ip) for ip in set(all_ips)}


def map_port_to_protocol(data: list[list])->dict[int, str]:
    return {int(log[PORT_INDEX]) :log[PROTOCOL_INDEX] for log in data}


def get_external_source_ips(data: list[list])->list[str]:
    return [log[SOURCE_IP_INDEX] for log in data if is_external_source_ip(log)]
