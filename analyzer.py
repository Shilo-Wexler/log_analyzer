from config import *

def is_external_ip(ip: str)->bool:
    return not ip.startswith(INTERNAL_IP_PREFIXES)


def get_external_source_ips(data: list[list])->list[str]:
    return [log[SOURCE_IP_INDEX] for log in data if is_external_ip(log[SOURCE_IP_INDEX])]


def get_sensitive_port_traffic(data: list[list])->list[list]:
    return [log for log in data if log[PORT_INDEX] in SENSITIVE_PORTS]


def get_large_packet_traffic(data: list[list])->list[list]:
    return [log for log in data if int(log[SIZE_INDEX]) > LARGE_PACKET]


def tag_traffic_size(data: list[list])->list[list]:
    return [log + ["LARGE"] if int(log[SIZE_INDEX]) > LARGE_PACKET else log + ["NORMAL"] for log in data ]


def count_requests_per_ip(data: list[list])->dict[str, int]:
    all_ips = [log[SOURCE_IP_INDEX] for log in data]
    return {ip: all_ips.count(ip) for ip in set(all_ips)}


def map_port_to_protocol(data: list[list])->dict[int, str]:
    return {int(log[PORT_INDEX]) :log[PROTOCOL_INDEX] for log in data}
