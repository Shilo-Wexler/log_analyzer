from reader import *
from analyzer import *

if __name__ == "__main__":
    data = load_network_log("network_traffic.log")
    detailed = get_suspicious_stream(data)
    count = count_suspicious_logs(detailed)
    print(list(detailed))
    print(count)