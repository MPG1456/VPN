#!/usr/bin/env python3
# nat.py - Network Address Translation for VPN server

import socket
import struct
import threading
import ipaddress
from collections import defaultdict
import time

class NATTable:
    """
    NAT (Network Address Translation) table for mapping client connections.
    
    When a client sends a packet through the VPN, the server needs to:
    1. Remember which client sent the packet
    2. Replace the source IP with the server's IP
    3. Replace the source port with a new port
    4. When response comes back, reverse the process
    
    This table stores all active mappings.
    """
    
    def __init__(self):
        # Main mapping table
        # Key: (client_ip, client_port, dest_ip, dest_port)
        # Value: (server_port, timestamp, client_socket, client_id)
        self.table = {}
        
        # Reverse lookup for responses
        # Key: (server_ip, server_port, dest_ip, dest_port)
        # Value: client_ip, client_port
        self.reverse_table = {}
        
        # Port assignment counter
        self.next_port = 10000
        self.port_lock = threading.Lock()
        
        # Timeout for stale entries (5 minutes)
        self.timeout = 300
        
        # Cleanup thread
        self.cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self.cleanup_thread.start()
    
    def add_entry(self, client_ip, client_port, dest_ip, dest_port, client_socket, client_id):
        """
        Add a new NAT mapping.
        
        Args:
            client_ip: Client's source IP (from TUN)
            client_port: Client's source port
            dest_ip: Destination IP the client is connecting to
            dest_port: Destination port
            client_socket: Socket connected to client
            client_id: User ID for tracking
        
        Returns:
            int: New source port assigned by NAT
        """
        with self.port_lock:
            # Find unused port
            assigned_port = self.next_port
            self.next_port += 1
            if self.next_port > 65535:
                self.next_port = 10000
        
        # Create primary key
        key = (client_ip, client_port, dest_ip, dest_port)
        
        # Store entry with timestamp
        entry = (assigned_port, time.time(), client_socket, client_id)
        self.table[key] = entry
        
        # Create reverse lookup
        # Server IP is obtained from the socket
        server_ip = client_socket.getsockname()[0]
        rev_key = (server_ip, assigned_port, dest_ip, dest_port)
        self.reverse_table[rev_key] = (client_ip, client_port)
        
        print(f"NAT: {client_ip}:{client_port} -> {dest_ip}:{dest_port} (port {assigned_port})")
        return assigned_port
    
    def lookup(self, src_ip, src_port, dest_ip, dest_port):
        """
        Look up a NAT mapping for incoming packets.
        
        Args:
            src_ip: Source IP of incoming packet (should be server IP)
            src_port: Source port of incoming packet
            dest_ip: Destination IP (should be server IP)
            dest_port: Destination port of incoming packet
        
        Returns:
            tuple: (client_ip, client_port, client_socket, client_id) or None
        """
        rev_key = (src_ip, src_port, dest_ip, dest_port)
        
        if rev_key in self.reverse_table:
            client_ip, client_port = self.reverse_table[rev_key]
            
            # Find the original entry to get socket and ID
            key = (client_ip, client_port, dest_ip, dest_port)
            if key in self.table:
                _, _, client_socket, client_id = self.table[key]
                return (client_ip, client_port, client_socket, client_id)
        
        return None
    
    def remove_entry(self, client_ip, client_port, dest_ip, dest_port):
        """
        Remove a NAT mapping when connection ends.
        """
        key = (client_ip, client_port, dest_ip, dest_port)
        if key in self.table:
            assigned_port, _, _, _ = self.table[key]
            server_ip = '0.0.0.0'  # We'll find this from reverse table
            
            # Remove from both tables
            del self.table[key]
            
            # Find and remove reverse entry
            for rk, rv in list(self.reverse_table.items()):
                if rv == (client_ip, client_port):
                    del self.reverse_table[rk]
                    break
            
            print(f"NAT: Removed entry for {client_ip}:{client_port}")
            return True
        return False
    
    def _cleanup_loop(self):
        """
        Background thread to remove stale NAT entries.
        """
        while True:
            time.sleep(60)  # Check every minute
            current_time = time.time()
            
            with self.port_lock:
                # Find stale entries
                stale_keys = []
                for key, (_, timestamp, _, _) in self.table.items():
                    if current_time - timestamp > self.timeout:
                        stale_keys.append(key)
                
                # Remove stale entries
                for key in stale_keys:
                    client_ip, client_port, dest_ip, dest_port = key
                    self.remove_entry(client_ip, client_port, dest_ip, dest_port)
                    
                if stale_keys:
                    print(f"NAT: Cleaned up {len(stale_keys)} stale entries")

class PacketParser:
    """
    Parse and modify IP packets.
    """
    
    @staticmethod
    def parse_ip_header(packet):
        """
        Parse IPv4 packet header.
        
        Returns:
            dict: Header fields
        """
        if len(packet) < 20:
            return None
        
        # First byte: version (4 bits) + IHL (4 bits)
        version = (packet[0] >> 4) & 0xF
        if version != 4:
            return None  # Only IPv4
        
        ihl = (packet[0] & 0xF) * 4  # IP header length in bytes
        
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
        """
        Parse TCP or UDP header.
        """
        if len(packet) < ihl + 8:
            return None
        
        src_port = (packet[ihl] << 8) | packet[ihl+1]
        dst_port = (packet[ihl+2] << 8) | packet[ihl+3]
        
        return {
            'src_port': src_port,
            'dst_port': dst_port
        }
    
    @staticmethod
    def modify_ip_addresses(packet, new_src_ip=None, new_dst_ip=None):
        """
        Modify source and/or destination IP in packet.
        Returns modified packet.
        """
        if new_src_ip:
            # Convert IP string to bytes
            src_bytes = socket.inet_aton(new_src_ip)
            packet = packet[:12] + src_bytes + packet[16:]
        
        if new_dst_ip:
            dst_bytes = socket.inet_aton(new_dst_ip)
            packet = packet[:16] + dst_bytes + packet[20:]
        
        # Recalculate checksum
        # Set checksum to 0 first
        packet = packet[:10] + b'\x00\x00' + packet[12:]
        # Recalculate (simplified - skip for now)
        
        return packet
    
    @staticmethod
    def modify_tcp_udp_ports(packet, ihl, new_src_port=None, new_dst_port=None):
        """
        Modify source and/or destination port in TCP/UDP header.
        """
        if new_src_port is not None:
            packet = packet[:ihl] + struct.pack('!H', new_src_port) + packet[ihl+2:]
        
        if new_dst_port is not None:
            packet = packet[:ihl+2] + struct.pack('!H', new_dst_port) + packet[ihl+4:]
        
        return packet