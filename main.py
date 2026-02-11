from reader import *
from analyzer import *
if "__main__" == __name__:
    data = (load_network_log('network_traffic.log'))
    print(count_requests_per_ip(data))

