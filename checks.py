from config import *

suspicion_checks ={
    'EXTERNAL_IP': lambda log: not log[SOURCE_IP_INDEX].startswith(INTERNAL_IP_PREFIXES) \
        or not log[DEST_IP_INDEX].startswith(INTERNAL_IP_PREFIXES),
    'SENSITIVE_PORT': lambda log: log[PORT_INDEX] in SENSITIVE_PORTS,
    'LARGE_PACKET': lambda log: int(log[SIZE_INDEX]) > LARGE_PACKET,
    'NIGHT_ACTIVITY': lambda log: 0 <= (int(log[TIMESTAMP_INDEX].split(" ")[1].split(":")[0])) <=6
}