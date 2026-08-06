#!/usr/bin/env python3
# traffic.py - Traffic monitoring and analysis

import socket
import struct
import threading
import time
import dns.resolver
import ipaddress
from collections import defaultdict
from datetime import datetime

class TrafficAnalyzer:
    """
    Analyzes network traffic to extract information.
    """
    
    # Protocol numbers
    PROTOCOL_TCP = 6
    PROTOCOL_UDP = 17
    PROTOCOL_ICMP = 1
    PROTOCOL_DNS = 53
    
    def __init__(self, db, dns_cache=None):
        self.db = db
        self.dns_cache = dns_cache or {}
        self.cache_lock = threading.Lock()
        self.domain_resolver = DomainResolver()
    
    def analyze_packet(self, packet, user_id, direction='out'):
        """
        Analyze a single IP packet.
        
        Args:
            packet: Raw IP packet bytes
            user_id: ID of user who sent/received this packet
            direction: 'out' (from client) or 'in' (to client)
        
        Returns:
            dict: Extracted information
        """
        try:
            # Parse IP header
            ip_info = self.parse_ip_header(packet)
            if not ip_info:
                return None
            
            # Parse transport header
            transport_info = self.parse_transport_header(packet, ip_info['ihl'])
            if not transport_info:
                return None
            
            result = {
                'timestamp': datetime.now().isoformat(),
                'src_ip': ip_info['src_ip'],
                'dst_ip': ip_info['dst_ip'],
                'protocol': ip_info['protocol'],
                'src_port': transport_info.get('src_port'),
                'dst_port': transport_info.get('dst_port'),
                'packet_size': len(packet)
            }
            
            # Try to resolve domain
            domain = self.resolve_domain(ip_info['dst_ip'], transport_info.get('dst_port'))
            result['domain'] = domain
            
            # Check for DNS query
            if ip_info['protocol'] == self.PROTOCOL_UDP and transport_info.get('dst_port') == self.PROTOCOL_DNS:
                domain_name = self.parse_dns_query(packet, ip_info['ihl'])
                if domain_name:
                    result['dns_query'] = domain_name
            
            # Check for HTTP host header
            if ip_info['protocol'] == self.PROTOCOL_TCP and transport_info.get('dst_port') == 80:
                host = self.parse_http_host(packet, ip_info['ihl'])
                if host:
                    result['http_host'] = host
            
            # Log to database
            self.db.log_traffic(
                user_id=user_id,
                dest_ip=ip_info['dst_ip'],
                dest_port=transport_info.get('dst_port'),
                dest_domain=domain,
                protocol=ip_info['protocol'],
                bytes_sent=len(packet) if direction == 'out' else 0,
                bytes_recv=len(packet) if direction == 'in' else 0
            )
            
            return result
            
        except Exception as e:
            print(f"Traffic analysis error: {e}")
            return None
    
    def parse_ip_header(self, packet):
        """Parse IPv4 header."""
        if len(packet) < 20:
            return None
        
        version = (packet[0] >> 4) & 0xF
        if version != 4:
            return None  # Only IPv4
        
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
            'dst_ip': dst_ip
        }
    
    def parse_transport_header(self, packet, ihl):
        """Parse TCP or UDP header."""
        if len(packet) < ihl + 8:
            return None
        
        protocol = packet[9]
        data_offset = ihl
        
        if protocol == self.PROTOCOL_TCP:
            src_port = (packet[data_offset] << 8) | packet[data_offset+1]
            dst_port = (packet[data_offset+2] << 8) | packet[data_offset+3]
        elif protocol == self.PROTOCOL_UDP:
            src_port = (packet[data_offset] << 8) | packet[data_offset+1]
            dst_port = (packet[data_offset+2] << 8) | packet[data_offset+3]
        else:
            return {'protocol': protocol}
        
        return {
            'protocol': protocol,
            'src_port': src_port,
            'dst_port': dst_port
        }
    
    def resolve_domain(self, ip_address, port=None):
        """Resolve IP to domain name with caching."""
        # Check cache first
        with self.cache_lock:
            if ip_address in self.dns_cache:
                cache_time, domain = self.dns_cache[ip_address]
                if time.time() - cache_time < 3600:  # 1 hour cache
                    return domain
        
        # Skip private IPs
        try:
            if ipaddress.ip_address(ip_address).is_private:
                return None
        except ValueError:
            return None
        
        # Try to resolve
        try:
            domain = socket.gethostbyaddr(ip_address)[0]
            with self.cache_lock:
                self.dns_cache[ip_address] = (time.time(), domain)
            return domain
        except (socket.herror, socket.gaierror):
            return None
    
    def parse_dns_query(self, packet, ihl):
        """Parse DNS query to extract domain name."""
        try:
            # UDP header is 8 bytes after IP header
            dns_offset = ihl + 8
            
            if len(packet) < dns_offset + 12:
                return None
            
            # Skip DNS header (12 bytes)
            dns_data = packet[dns_offset + 12:]
            
            # Parse domain name from query
            domain_parts = []
            pos = 0
            while pos < len(dns_data):
                length = dns_data[pos]
                if length == 0:
                    break
                if length & 0xC0 == 0xC0:  # Compression pointer
                    break
                if pos + length + 1 <= len(dns_data):
                    domain_parts.append(dns_data[pos+1:pos+length+1].decode('ascii', errors='ignore'))
                    pos += length + 1
                else:
                    break
            
            if domain_parts:
                return '.'.join(domain_parts)
            
        except Exception:
            pass
        return None
    
    def parse_http_host(self, packet, ihl):
        """Parse HTTP Host header."""
        try:
            # TCP header is at ihl
            # TCP header length is (packet[ihl+12] >> 4) * 4
            tcp_header_len = ((packet[ihl+12] >> 4) * 4)
            data_offset = ihl + tcp_header_len
            
            # Try to find "Host: " in the data
            data = packet[data_offset:data_offset+1024]  # First 1KB is enough
            for line in data.decode('ascii', errors='ignore').split('\n'):
                if line.lower().startswith('host:'):
                    host = line[5:].strip()
                    return host
        except Exception:
            pass
        return None

class DomainResolver:
    """
    DNS resolution with caching and fallbacks.
    """
    
    def __init__(self):
        self.cache = {}
        self.lock = threading.Lock()
    
    def resolve(self, domain):
        """Resolve domain to IP address."""
        # Check cache
        with self.lock:
            if domain in self.cache:
                cache_time, ips = self.cache[domain]
                if time.time() - cache_time < 300:  # 5 minute cache
                    return ips
        
        try:
            # Try system resolver
            answers = socket.getaddrinfo(domain, None)
            ips = list(set([a[4][0] for a in answers]))
            
            with self.lock:
                self.cache[domain] = (time.time(), ips)
            return ips
            
        except socket.gaierror:
            return []
    
    def reverse(self, ip):
        """Reverse resolve IP to domain."""
        try:
            # Check cache
            with self.lock:
                # ... (cache check omitted for brevity)
                pass
            
            domain = socket.gethostbyaddr(ip)[0]
            return domain
        except socket.herror:
            return None