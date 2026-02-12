from reader import *
from analyzer import *
if "__main__" == __name__:
    data = (load_network_log('network_traffic.log'))
    sus = analyze_all_logs(data)
    for i in sus:
        if i:
            print(i)


