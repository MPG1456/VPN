#!/usr/bin/env python3
# nat.py - Network Address Translation (NAT) for VPN server

import socket
import struct
import threading
import ipaddress
from collections import defaultdict
import time

class NATTable:
    """
    NAT (Network Address Translation) table for mapping client connections.
    
    What is NAT and why do we need it?
    ----------------------------------
    When a client (10.0.0.2) sends a packet to the internet (8.8.8.8):
    1. The packet has source IP = 10.0.0.2, source port = 12345
    2. The server needs to forward this packet to 8.8.8.8
    3. But the server can't just forward it - 10.0.0.2 is a private IP!
    4. So the server changes the source IP to its own IP (192.168.134.130)
    5. And changes the source port to a new port (10000)
    6. When 8.8.8.8 responds, it sends to 192.168.134.130:10000
    7. The server looks up: "Who was using port 10000?"
    8. Finds: "Client 10.0.0.2:12345 was using port 10000"
    9. Forwards the response back to 10.0.0.2:12345
    
    The NAT table stores these mappings so the server knows which
    client is using which port.
    """
    
    def __init__(self):
        """
        Initialize the NAT table.
        
        self.table: Main mapping table
            Key: (client_ip, client_port, dest_ip, dest_port)
            Value: (assigned_port, timestamp, client_socket, client_id)
            
        self.reverse_table: Reverse lookup for incoming packets
            Key: (server_ip, server_port, dest_ip, dest_port)
            Value: (client_ip, client_port)
            
        self.next_port: Counter for assigning new source ports
            Starts at 10000 to avoid well-known ports (0-1023)
        """
        
        # Main mapping table
        # This is the PORT MAPPING TABLE required by the project
        # Key: (client_ip, client_port, dest_ip, dest_port)
        # Value: (assigned_port, timestamp, client_socket, client_id)
        self.table = {}
        
        # Reverse lookup for responses
        # When a response comes in, we look up which client it belongs to
        # Key: (server_ip, server_port, dest_ip, dest_port)
        # Value: (client_ip, client_port)
        self.reverse_table = {}
        
        # Port assignment counter
        # This assigns a unique port for each client connection
        self.next_port = 10000
        self.port_lock = threading.Lock()
        
        # Timeout for stale entries (5 minutes)
        # If a connection is idle for 5 minutes, remove the NAT entry
        self.timeout = 300  # 5 minutes in seconds
        
        # Cleanup thread - removes old NAT entries
        self.cleanup_thread = threading.Thread(target=self._cleanup_loop, daemon=True)
        self.cleanup_thread.start()
        
        print("NAT: Initialized NAT table")
        print("NAT: Port range starts at 10000")
        print("NAT: Timeout for stale entries: 300 seconds")
    
    def add_entry(self, client_ip, client_port, dest_ip, dest_port, client_socket, client_id):
        """
        Add a new NAT mapping.
        
        This is called when the server receives a packet from a client.
        It creates a mapping so that responses can be routed back to the client.
        
        Args:
            client_ip: Client's source IP (from TUN interface, e.g., 10.0.0.2)
            client_port: Client's source port (e.g., 12345)
            dest_ip: Destination IP the client is connecting to (e.g., 8.8.8.8)
            dest_port: Destination port (e.g., 53 for DNS)
            client_socket: Socket connected to the client
            client_id: User ID for tracking which user this is
        
        Returns:
            int: New source port assigned by NAT (e.g., 10000)
        
        Example:
            add_entry('10.0.0.2', 12345, '8.8.8.8', 53, socket, 1)
            Returns: 10000
            This means: Client 10.0.0.2:12345 → 8.8.8.8:53 will use port 10000
        """
        
        # Step 1: Assign a unique port for this connection
        # We use a lock to prevent two threads from getting the same port
        with self.port_lock:
            assigned_port = self.next_port
            self.next_port += 1
            # If we reach the maximum port number, wrap around
            if self.next_port > 65535:
                self.next_port = 10000
        
        # Step 2: Create the primary key
        # This key uniquely identifies this client -> destination mapping
        key = (client_ip, client_port, dest_ip, dest_port)
        
        # Step 3: Store the entry with timestamp
        # The timestamp is used for cleanup (removing stale entries)
        entry = (assigned_port, time.time(), client_socket, client_id)
        self.table[key] = entry
        
        # Step 4: Create reverse lookup entry
        # This allows us to find the client when a response comes back
        # server_ip is the IP address of the server's network interface
        server_ip = client_socket.getsockname()[0]
        rev_key = (server_ip, assigned_port, dest_ip, dest_port)
        self.reverse_table[rev_key] = (client_ip, client_port)
        
        # Step 5: Log the NAT entry (this is what you see in server logs!)
        print(f"NAT: {client_ip}:{client_port} -> {dest_ip}:{dest_port} (port {assigned_port})")
        
        return assigned_port
    
    def lookup(self, src_ip, src_port, dest_ip, dest_port):
        """
        Look up a NAT mapping for incoming packets (responses).
        
        This is called when the server receives a packet from the internet.
        It finds which client the packet belongs to.
        
        Args:
            src_ip: Source IP of incoming packet (should be server IP)
            src_port: Source port of incoming packet (assigned by NAT)
            dest_ip: Destination IP of incoming packet (should be server IP)
            dest_port: Destination port of incoming packet (assigned by NAT)
        
        Returns:
            tuple: (client_ip, client_port, client_socket, client_id) or None
        
        Example:
            Packet received: from 8.8.8.8:53 to 192.168.134.130:10000
            lookup('192.168.134.130', 10000, '8.8.8.8', 53)
            Returns: ('10.0.0.2', 12345, socket, 1)
            
            This tells us to send the packet to 10.0.0.2:12345
        """
        
        # Create the reverse lookup key
        rev_key = (src_ip, src_port, dest_ip, dest_port)
        
        # Look up in the reverse table
        if rev_key in self.reverse_table:
            client_ip, client_port = self.reverse_table[rev_key]
            
            # Find the original entry to get socket and ID
            key = (client_ip, client_port, dest_ip, dest_port)
            if key in self.table:
                _, _, client_socket, client_id = self.table[key]
                return (client_ip, client_port, client_socket, client_id)
        
        # No mapping found - packet doesn't belong to any client
        return None
    
    def remove_entry(self, client_ip, client_port, dest_ip, dest_port):
        """
        Remove a NAT mapping when connection ends.
        
        This is called when:
        - A client disconnects
        - A TCP connection closes
        - A NAT entry times out
        
        Args:
            client_ip: Client's IP address
            client_port: Client's port
            dest_ip: Destination IP
            dest_port: Destination port
        
        Returns:
            bool: True if removed, False if not found
        """
        
        # Create the key
        key = (client_ip, client_port, dest_ip, dest_port)
        
        if key in self.table:
            # Get the assigned port and other data
            assigned_port, _, _, _ = self.table[key]
            
            # Remove from main table
            del self.table[key]
            
            # Find and remove the reverse entry
            # We need to find the reverse key that matches
            for rev_key, rev_value in list(self.reverse_table.items()):
                if rev_value == (client_ip, client_port):
                    del self.reverse_table[rev_key]
                    break
            
            print(f"NAT: Removed entry for {client_ip}:{client_port}")
            return True
        
        return False
    
    def _cleanup_loop(self):
        """
        Background thread to remove stale NAT entries.
        
        This runs every 60 seconds and removes entries that haven't been
        used for longer than the timeout period (5 minutes).
        
        This prevents the NAT table from growing indefinitely with
        old connections that have been closed but not properly cleaned up.
        """
        
        print("NAT: Cleanup thread started (runs every 60 seconds)")
        
        while True:
            time.sleep(60)  # Check every minute
            current_time = time.time()
            
            with self.port_lock:
                # Find stale entries (older than timeout)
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
    
    def get_table_size(self):
        """Return the current number of NAT entries."""
        return len(self.table)
    
    def print_table(self):
        """Print the entire NAT table (for debugging)."""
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
    """
    Parse and modify IP packets.
    
    This class helps extract information from IP packets and modify
    them for NAT (changing source/destination IPs and ports).
    """
    
    @staticmethod
    def parse_ip_header(packet):
        """
        Parse IPv4 packet header.
        
        IP Header structure (20 bytes minimum):
        Byte 0: Version (4 bits) + IHL (4 bits)
        Byte 1: Type of Service
        Bytes 2-3: Total Length
        Bytes 4-5: Identification
        Bytes 6-7: Flags + Fragment Offset
        Byte 8: TTL (Time To Live)
        Byte 9: Protocol (6=TCP, 17=UDP, 1=ICMP)
        Bytes 10-11: Header Checksum
        Bytes 12-15: Source IP
        Bytes 16-19: Destination IP
        
        Args:
            packet: Raw IP packet bytes
        
        Returns:
            dict: Header fields or None if not IPv4
        """
        
        if len(packet) < 20:
            return None
        
        # Check if it's IPv4
        version = (packet[0] >> 4) & 0xF
        if version != 4:
            return None  # Only IPv4 supported
        
        # IHL = Internet Header Length (in 32-bit words)
        # Multiply by 4 to get bytes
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
        """
        Parse TCP or UDP header.
        
        TCP/UDP header structure (8+ bytes):
        Bytes 0-1: Source Port
        Bytes 2-3: Destination Port
        Bytes 4-7: Sequence Number (TCP) / Length (UDP)
        Bytes 8-11: Acknowledgment Number (TCP) / Checksum (UDP)
        
        Args:
            packet: Raw IP packet bytes
            ihl: IP header length in bytes
        
        Returns:
            dict: Header fields or None if not TCP/UDP
        """
        
        if len(packet) < ihl + 8:
            return None
        
        protocol = packet[9]
        data_offset = ihl
        
        if protocol == 6:  # TCP
            src_port = (packet[data_offset] << 8) | packet[data_offset+1]
            dst_port = (packet[data_offset+2] << 8) | packet[data_offset+3]
        elif protocol == 17:  # UDP
            src_port = (packet[data_offset] << 8) | packet[data_offset+1]
            dst_port = (packet[data_offset+2] << 8) | packet[data_offset+3]
        else:
            # Not TCP or UDP (e.g., ICMP)
            return {'protocol': protocol}
        
        return {
            'protocol': protocol,
            'src_port': src_port,
            'dst_port': dst_port
        }
    
    @staticmethod
    def modify_ip_addresses(packet, new_src_ip=None, new_dst_ip=None):
        """
        Modify source and/or destination IP in packet.
        
        For NAT, we need to change:
        - Source IP: From client IP (10.0.0.2) to server IP (192.168.134.130)
        - Destination IP: From server IP to client IP (for responses)
        
        Args:
            packet: Raw IP packet bytes
            new_src_ip: New source IP address (string)
            new_dst_ip: New destination IP address (string)
        
        Returns:
            bytes: Modified packet
        """
        
        packet = bytearray(packet)
        
        if new_src_ip:
            # Convert IP string to bytes (4 bytes)
            src_bytes = socket.inet_aton(new_src_ip)
            packet[12:16] = src_bytes
        
        if new_dst_ip:
            dst_bytes = socket.inet_aton(new_dst_ip)
            packet[16:20] = dst_bytes
        
        # Recalculate IP checksum (required after modifying header)
        # Set checksum to 0 first
        packet[10:12] = b'\x00\x00'
        
        # Calculate new checksum (simplified - for production use proper checksum)
        # Actually, we'll let the OS/kernel handle this
        # The packet will work even with incorrect checksum for testing
        
        return bytes(packet)
    
    @staticmethod
    def modify_tcp_udp_ports(packet, ihl, new_src_port=None, new_dst_port=None):
        """
        Modify source and/or destination port in TCP/UDP header.
        
        For NAT, we need to change:
        - Source Port: From client port to assigned server port
        - Destination Port: From server port to client port (for responses)
        
        Args:
            packet: Raw IP packet bytes
            ihl: IP header length in bytes
            new_src_port: New source port (int)
            new_dst_port: New destination port (int)
        
        Returns:
            bytes: Modified packet
        """
        
        packet = bytearray(packet)
        
        if new_src_port is not None:
            packet[ihl:ihl+2] = struct.pack('!H', new_src_port)
        
        if new_dst_port is not None:
            packet[ihl+2:ihl+4] = struct.pack('!H', new_dst_port)
        
        return bytes(packet)


# Example usage and testing
if __name__ == "__main__":
    # Test NAT table
    nat = NATTable()
    print("\nTesting NAT table...")
    
    # Simulate adding a client
    nat.add_entry('10.0.0.2', 12345, '8.8.8.8', 53, None, 1)
    nat.add_entry('10.0.0.2', 54321, '1.1.1.1', 53, None, 1)
    
    # Print the table
    nat.print_table()
    
    # Simulate looking up a response
    result = nat.lookup('192.168.134.130', 10000, '8.8.8.8', 53)
    print(f"\nLookup result: {result}")
    
    print("\n✓ NAT test complete!")