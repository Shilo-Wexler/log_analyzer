from config import *

suspicion_checks ={
    'EXTERNAL_IP': lambda row: not row[SOURCE_IP_INDEX].startswith(INTERNAL_IP_PREFIXES) \
        or not row[DEST_IP_INDEX].startswith(INTERNAL_IP_PREFIXES),
    'SENSITIVE_PORT': lambda row: row[PORT_INDEX] in SENSITIVE_PORTS,
    'LARGE_PACKET': lambda row: int(row[SIZE_INDEX]) > LARGE_PACKET,
    'NIGHT_ACTIVITY': lambda row: 0 <= (int(row[TIMESTAMP_INDEX].split(" ")[1].split(":")[0])) <=6
}