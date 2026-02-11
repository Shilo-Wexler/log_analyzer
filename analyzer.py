from config import *

def is_external_ip(ip: str)->bool:
    return not ip.startswith(INTERNAL_IP_PREFIXES)

def get_external_source_ips(data: list[list])->list[str]:
    return [row[SOURCE_IP_INDEX] for row in data if is_external_ip(row[SOURCE_IP_INDEX])]
def get_sensitive_port_traffic(data: list[list])->list[list]:
    return [port for port in data if port[PORT_INDEX] in SENSITIVE_PORTS]