from reader import *
from analyzer import *
if "__main__" == __name__:
    data = (load_network_log('network_traffic.log'))
    print(map_port_to_protocol(data))


