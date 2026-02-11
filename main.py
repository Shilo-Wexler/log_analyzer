from reader import *
from analyzer import *
if "__main__" == __name__:
    data = (load_network_log('network_traffic.log'))
    print(get_large_packet_traffic(data))

