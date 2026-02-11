import csv
from typing import Generator, List


def load_network_log(path: str) -> Generator[list[str], None, None]:
    with open(path, newline='', encoding='utf-8') as f:
        reader = csv.reader(f)
        for log in reader:
            yield [field.strip() for field in log]

