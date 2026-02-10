from config import *

def is_external_ip(ip: str)->bool:
    return not ip.startswith(INTERNAL_IP_PREFIXES)

def get_external_source_ips(data: list[list])->list[str]:
    return [row[SOURCE_IP_INDEX] for row in data if is_external_ip(row[SOURCE_IP_INDEX])]