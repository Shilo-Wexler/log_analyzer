from reader import *
from reporter import *
from analyzer import *

if __name__ == "__main__":
    d = analyze_log("network_traffic.log")
    print(generate_report(d))