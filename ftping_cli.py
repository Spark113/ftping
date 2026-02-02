from asyncio import timeout
from itertools import count, permutations
from tabnanny import verbose
import os
from scapy.all import *

ping_rgular=b'abcdefghijklmnopqrstuvwabcdefghi'
counk=64000
def print_packet(d_packet):
    print(d_packet[Raw].load)

def filter(packet):
    return packet.haslayer(IP) and packet.haslayer(ICMP) and packet[Raw].load!=ping_rgular


def send_file(file_name,file_name_srv):
    global counk
    file_size = os.path.getsize(file_name)
    print(file_size)
    print('hi')

    req = IP(dst='127.0.0.1') / ICMP(type='echo-request') / (f'file~{file_name_srv}~{file_size}')
    send(req, verbose=False)
    try:
        #print(req)
        send(req,verbose=False)
        with open(file_name, 'rb') as f:
            while (True):
                line = f.read(counk)
                if not line:
                    break
                req = IP(dst='127.0.0.1') / ICMP(type='echo-request') / (b'write~'+line)
                #print(req)
                send(req,verbose=False)
                data=sniff_pac()
                while(data[Raw].load!=b'ack'):
                    send(req,verbose=False)
                    data = sniff_pac()
            req= IP(dst='127.0.0.1') / ICMP(type='echo-request') / 'stop'
            send(req)
    except Exception as err:
        print(err)






def sniff_pac():
    data = sniff(iface='\\Device\\NPF_Loopback',lfilter=filter,count=1,timeout=2)#, prn=print_packet)
    if len(data)>0:
        data = data[0]
        return data
    return IP(dst='127.0.0.1') / ICMP(type='echo-request') / 'nothing'

def main(file_name,file_name_srv):
    req = IP(dst='127.0.0.1') / ICMP(type='echo-request') / 'send'
    send(req,verbose=False)
    data=sniff_pac()
    if data[Raw].load==b'ok':
        send_file(file_name,file_name_srv)


if __name__=='__main__':
    #print(get_if_list())
    #data=sniff(iface='\\Device\\NPF_Loopback',count=1,lfilter=filter, prn=print_packet)
    #print('-------------------------------------------')
    #print(data)
    #data=data[0]
    #data.show()
    file_name=r'D:\Stages\Stage1\vidd.mp4'
    file_name_srv=r'D:\Stages\Stage0\vidd1.mp4'
    #req = IP(dst='127.0.0.1') / ICMP(type='echo-request') / file_name_srv
    #send(req)
    #data = sniff(iface='\\Device\\NPF_Loopback', count=1, lfilter=filter, prn=print_packet,timeout=1)
    #print(len(data))
    main(file_name,file_name_srv)