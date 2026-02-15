import csv
import sys
from typing import Generator


def load_network_log(path: str) -> Generator[list[str], None, None]|None:
    try:
        with open(path, newline='', encoding='utf-8') as f:
            reader = csv.reader(f)
            for log in reader:
                yield [field.strip() for field in log]
    except FileNotFoundError:
        print(f"Error: The file at '{path}' was not found.")
        sys.exit(1)
    except PermissionError:
        print(f"Error: Permission denied to read '{path}'.")
        sys.exit(1)

