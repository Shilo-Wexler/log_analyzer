from reader import *
from analyzer import *
if "__main__" == __name__:
    data = (load_network_log('network_traffic.log'))
    print(get_highly_suspicions_ips(get_suspicions_per_ip(data)))


