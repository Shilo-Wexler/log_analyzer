import csv

def load_network_log(path: str) -> list[list]:
    flow_records = []
    with open(path, newline='', encoding='utf-8') as f:
        reader = csv.reader(f)
        for log in reader:
            clean_log = [field.strip() for field in log]
            flow_records.append(clean_log)
    return flow_records
