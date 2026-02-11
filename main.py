if "__main__" == __name__:
    from reader import *
    from analyzer import *
    data = (load_network_log('network_traffic.log'))
    print(get_external_source_ips(data))
    print(get_sensitive_port_traffic(data))

