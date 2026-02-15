from config import SOURCE_IP_INDEX, INTERNAL_IP_PREFIXES, DEST_IP_INDEX, PORT_INDEX, LARGE_PACKET, SENSITIVE_PORTS

suspicion_checks ={
    'EXTERNAL_IP': lambda row, hour, size: not row[SOURCE_IP_INDEX].startswith(INTERNAL_IP_PREFIXES) \
        or not row[DEST_IP_INDEX].startswith(INTERNAL_IP_PREFIXES),
    'SENSITIVE_PORT': lambda row, hour, size: row[PORT_INDEX] in SENSITIVE_PORTS,
    'LARGE_PACKET': lambda row, hour, size: size > LARGE_PACKET,
    'NIGHT_ACTIVITY': lambda row, hour, size: 0 <= hour <=6
}