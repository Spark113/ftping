from asyncio import timeout
from traceback import print_tb
import socket

from numpy.ma.core import count
from scapy.all import *

ping_rgular=b'abcdefghijklmnopqrstuvwabcdefghi'

def print_packet(d_packet):
    print(d_packet[Raw].load)

def filter(packet):
    return packet.haslayer(IP) and packet.haslayer(ICMP) and packet[Raw].load!=ping_rgular


def put_in_file(file_srv, expected_size):
    try:
        with open(file_srv, 'wb') as f:
            received_bytes = 0
            while received_bytes < expected_size:
                data = sniff_pac()

                if data[Raw].load==b'nothing' or not data.haslayer(Raw):
                    continue

                payload = data[Raw].load
                if payload.startswith(b'write~'):
                    chunk = payload[6:]
                    bytes_to_write = min(len(chunk), expected_size - received_bytes)
                    f.write(chunk[:bytes_to_write])
                    received_bytes += bytes_to_write

                    req = IP(dst='127.0.0.1') / ICMP(type='echo-request') / b'ack'
                    send(req, verbose=False)

                elif payload == b'stop':
                    break

        print(f'File received')

    except Exception as err:
        print('Error receiving file: ' + str(err))


def sniff_pac():
    data = sniff(iface='\\Device\\NPF_Loopback',lfilter=filter,count=1,timeout=2)#, prn=print_packet)
    if len(data)>0:
        data = data[0]
        return data
    return IP(dst='127.0.0.1') / ICMP(type='echo-request') / 'nothing'

def main():
    while True:
        data = sniff_pac()
        if data[Raw].load == b'send':
            req = IP(dst='127.0.0.1') / ICMP(type='echo-request') / 'ok'
            send(req, verbose=False)
            data = sniff_pac()

            if data and data.haslayer(Raw) and data[Raw].load.startswith(b'file~'):
                parts = data[Raw].load.split(b'~')

                if len(parts) < 3:
                    print('Error: Invalid file metadata received.')
                    return

                file_name = parts[1].decode()
                file_size = int(parts[2].decode())
                put_in_file(file_name, file_size)
                return


if __name__=='__main__':
    #data = sniff_pac()
    main()
