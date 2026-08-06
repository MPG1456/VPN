import socket
import struct
import threading
import ipaddress
from collections import defaultdict
import time

class NATTable:
    def __init__(self):
        self.table = {}
        
        self.reverse_table = {}
        
        self.next_port = 10000
        self.port_lock = threading.Lock()
        
        self.timeout = 300
        
        self.cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self.cleanup_thread.start()
        
        print("NAT: Initialized NAT table")
        print("NAT: Port range starts at 10000")
        print("NAT: Timeout for stale entries: 300 seconds")
    
    def add_entry(self, client_ip, client_port, dest_ip, dest_port, client_socket, client_id):
        with self.port_lock:
            assigned_port = self.next_port
            self.next_port += 1
            if self.next_port > 65535:
                self.next_port = 10000
        
        key = (client_ip, client_port, dest_ip, dest_port)
        
        entry = (assigned_port, time.time(), client_socket, client_id)
        self.table[key] = entry
        
        server_ip = client_socket.getsockname()[0]
        rev_key = (server_ip, assigned_port, dest_ip, dest_port)
        self.reverse_table[rev_key] = (client_ip, client_port)
        
        print(f"NAT: {client_ip}:{client_port} -> {dest_ip}:{dest_port} (port {assigned_port})")
        
        return assigned_port
    
    def lookup(self, src_ip, src_port, dest_ip, dest_port):
        rev_key = (src_ip, src_port, dest_ip, dest_port)
        
        if rev_key in self.reverse_table:
            client_ip, client_port = self.reverse_table[rev_key]
            
            key = (client_ip, client_port, dest_ip, dest_port)
            if key in self.table:
                _, _, client_socket, client_id = self.table[key]
                return (client_ip, client_port, client_socket, client_id)
        
        return None
    
    def remove_entry(self, client_ip, client_port, dest_ip, dest_port):
        key = (client_ip, client_port, dest_ip, dest_port)
        
        if key in self.table:
            assigned_port, _, _, _ = self.table[key]
            
            del self.table[key]
            
            for rev_key, rev_value in list(self.reverse_table.items()):
                if rev_value == (client_ip, client_port):
                    del self.reverse_table[rev_key]
                    break
            
            print(f"NAT: Removed entry for {client_ip}:{client_port}")
            return True
        
        return False
    
    def _cleanup_loop(self):
        print("NAT: Cleanup thread started (runs every 60 seconds)")
        
        while True:
            time.sleep(60)
            current_time = time.time()
            
            with self.port_lock:
                stale_keys = []
                for key, (_, timestamp, _, _) in self.table.items():
                    if current_time - timestamp > self.timeout:
                        stale_keys.append(key)
                
                for key in stale_keys:
                    client_ip, client_port, dest_ip, dest_port = key
                    self.remove_entry(client_ip, client_port, dest_ip, dest_port)
                    
                if stale_keys:
                    print(f"NAT: Cleaned up {len(stale_keys)} stale entries")
    
    def get_table_size(self):
        return len(self.table)
    
    def print_table(self):
        print("\n=== NAT TABLE ===")
        print("Client IP:Port -> Dest IP:Port = Assigned Port")
        print("-" * 50)
        for key, value in self.table.items():
            client_ip, client_port, dest_ip, dest_port = key
            assigned_port, _, _, _ = value
            print(f"{client_ip}:{client_port} -> {dest_ip}:{dest_port} = {assigned_port}")
        print("=" * 50)
        print(f"Total entries: {len(self.table)}")


class PacketParser:
    
    @staticmethod
    def parse_ip_header(packet):
        
        if len(packet) < 20:
            return None
        
        version = (packet[0] >> 4) & 0xF
        if version != 4:
            return None
        
        ihl = (packet[0] & 0xF) * 4
        
        total_length = (packet[2] << 8) | packet[3]
        protocol = packet[9]
        src_ip = socket.inet_ntoa(packet[12:16])
        dst_ip = socket.inet_ntoa(packet[16:20])
        
        return {
            'version': version,
            'ihl': ihl,
            'total_length': total_length,
            'protocol': protocol,
            'src_ip': src_ip,
            'dst_ip': dst_ip,
            'packet': packet
        }
    
    @staticmethod
    def parse_tcp_udp_header(packet, ihl):
        
        if len(packet) < ihl + 8:
            return None
        
        protocol = packet[9]
        data_offset = ihl
        
        if protocol == 6:
            src_port = (packet[data_offset] << 8) | packet[data_offset+1]
            dst_port = (packet[data_offset+2] << 8) | packet[data_offset+3]
        elif protocol == 17:
            src_port = (packet[data_offset] << 8) | packet[data_offset+1]
            dst_port = (packet[data_offset+2] << 8) | packet[data_offset+3]
        else:
            return {'protocol': protocol}
        
        return {
            'protocol': protocol,
            'src_port': src_port,
            'dst_port': dst_port
        }
    
    @staticmethod
    def modify_ip_addresses(packet, new_src_ip=None, new_dst_ip=None):
        
        packet = bytearray(packet)
        
        if new_src_ip:
            src_bytes = socket.inet_aton(new_src_ip)
            packet[12:16] = src_bytes
        
        if new_dst_ip:
            dst_bytes = socket.inet_aton(new_dst_ip)
            packet[16:20] = dst_bytes
        
        packet[10:12] = b'\x00\x00'
        
        return bytes(packet)
    
    @staticmethod
    def modify_tcp_udp_ports(packet, ihl, new_src_port=None, new_dst_port=None):
        packet = bytearray(packet)
        
        if new_src_port is not None:
            packet[ihl:ihl+2] = struct.pack('!H', new_src_port)
        
        if new_dst_port is not None:
            packet[ihl+2:ihl+4] = struct.pack('!H', new_dst_port)
        
        return bytes(packet)


if __name__ == "__main__":
    nat = NATTable()
    print("\nTesting NAT table...")
    
    nat.add_entry('10.0.0.2', 12345, '8.8.8.8', 53, None, 1)
    nat.add_entry('10.0.0.2', 54321, '1.1.1.1', 53, None, 1)
    
    nat.print_table()
    
    result = nat.lookup('192.168.134.130', 10000, '8.8.8.8', 53)
    print(f"\nLookup result: {result}")
    
    print("\n✓ NAT test complete!")