#!/usr/bin/env python3
# server.py - Main VPN Server

import socket
import threading
import time
import struct
import signal
import sys
from config import Config
from encryption import encrypt_packet, decrypt_packet, PACKET_DATA, PACKET_AUTH, PACKET_CONTROL
from tun import create_tun_interface, configure_tun_interface, read_tun_packet, write_tun_packet
from nat import NATTable, PacketParser
from database import Database
from auth import AuthHandler, ClientAuth
from ratelimit import GlobalRateLimiter
from traffic import TrafficAnalyzer
from collections import defaultdict

class VPNServer:
    """
    Main VPN Server class.
    
    Handles:
    1. Client connections (TCP)
    2. Authentication
    3. Data forwarding with NAT
    4. Rate limiting
    5. Traffic logging
    """
    
    def __init__(self, host=None, port=None):
        self.host = host or Config.SERVER_HOST
        self.port = port or Config.SERVER_PORT
        
        # Components
        self.db = Database()
        self.auth_handler = AuthHandler(self.db)
        self.nat_table = NATTable()
        self.rate_limiter = GlobalRateLimiter()
        self.traffic_analyzer = TrafficAnalyzer(self.db)
        
        # Client tracking
        self.clients = {}  # client_socket -> client_info
        self.client_lock = threading.Lock()
        
        # TUN interface
        self.tun_fd = None
        self.tun_interface_name = Config.TUN_INTERFACE_NAME
        
        # Server socket
        self.server_socket = None
        self.running = True
        
        # Stats
        self.stats = {
            'total_connections': 0,
            'active_connections': 0,
            'total_bytes': 0,
            'start_time': time.time()
        }
        self.stats_lock = threading.Lock()
    
    def start(self):
        """Start the VPN server."""
        print("=" * 60)
        print("VPN SERVER STARTING")
        print("=" * 60)
        
        # Create TUN interface on server side
        print("\n[1/4] Setting up TUN interface...")
        try:
            self.tun_fd = create_tun_interface(self.tun_interface_name)
            # Configure with server IP
            configure_tun_interface(
                self.tun_interface_name,
                Config.TUN_SERVER_IP
            )
            print(f"✓ TUN interface ready (IP: {Config.TUN_SERVER_IP})")
        except Exception as e:
            print(f"✗ Failed to set up TUN interface: {e}")
            return
        
        # Start TCP server
        print("\n[2/4] Starting TCP server...")
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(50)
            print(f"✓ Server listening on {self.host}:{self.port}")
        except Exception as e:
            print(f"✗ Failed to start server: {e}")
            return
        
        # Start TUN reader thread
        print("\n[3/4] Starting TUN reader...")
        tun_thread = threading.Thread(target=self._tun_reader_loop, daemon=True)
        tun_thread.start()
        print("✓ TUN reader started")
        
        # Start stats thread
        print("\n[4/4] Starting stats logger...")
        stats_thread = threading.Thread(target=self._stats_logger_loop, daemon=True)
        stats_thread.start()
        print("✓ Stats logger started")
        
        print("\n" + "=" * 60)
        print("SERVER READY!")
        print(f"  - TUN: {self.tun_interface_name} ({Config.TUN_SERVER_IP})")
        print(f"  - TCP: {self.host}:{self.port}")
        print("=" * 60)
        print("\nPress Ctrl+C to stop\n")
        
        # Main accept loop
        try:
            while self.running:
                try:
                    client_socket, client_addr = self.server_socket.accept()
                    print(f"\n[+] New connection from {client_addr[0]}:{client_addr[1]}")
                    
                    # Handle client in separate thread
                    thread = threading.Thread(
                        target=self._handle_client,
                        args=(client_socket, client_addr)
                    )
                    thread.daemon = True
                    thread.start()
                    
                    with self.stats_lock:
                        self.stats['total_connections'] += 1
                        
                except socket.timeout:
                    continue
                except Exception as e:
                    if self.running:
                        print(f"Error accepting connection: {e}")
        except KeyboardInterrupt:
            print("\nShutting down...")
        finally:
            self.stop()
    
    def stop(self):
        """Stop the server cleanly."""
        print("\n[*] Shutting down server...")
        self.running = False
        
        # Close all client connections
        with self.client_lock:
            for client_socket in list(self.clients.keys()):
                try:
                    client_socket.close()
                except:
                    pass
            self.clients.clear()
        
        # Close server socket
        if self.server_socket:
            try:
                self.server_socket.close()
            except:
                pass
        
        # Clean up TUN interface
        # Uncomment if you want to delete TUN on shutdown
        # delete_tun_interface(self.tun_interface_name)
        
        print("[*] Server stopped")
    
    def _handle_client(self, client_socket, client_addr):
        """
        Handle a single client connection.
        """
        try:
            # Step 1: Authentication
            user = self.auth_handler.handle_client_auth(client_socket, client_addr)
            if not user:
                client_socket.close()
                return
            
            username = user['username']
            user_id = user['id']
            print(f"[+] {username} authenticated successfully")
            
            # Step 2: Get/create rate limiter
            limiter = self.rate_limiter.get_limiter(
                user_id,
                max_rate=user.get('bandwidth_limit', Config.DEFAULT_BANDWIDTH_LIMIT),
                max_quota=user.get('total_quota', Config.DEFAULT_QUOTA_LIMIT)
            )
            
            # Step 3: Add to clients list
            client_info = {
                'user_id': user_id,
                'username': username,
                'addr': client_addr,
                'limiter': limiter,
                'connected_at': time.time(),
                'bytes_sent': 0,
                'bytes_received': 0
            }
            with self.client_lock:
                self.clients[client_socket] = client_info
                self.stats['active_connections'] = len(self.clients)
            
            print(f"[+] {username} now has {len(self.clients)} active connections")
            
            # Step 4: Process packets
            while self.running:
                try:
                    # Receive packet length
                    length_bytes = client_socket.recv(4)
                    if not length_bytes:
                        break
                    
                    data_len = struct.unpack('!I', length_bytes)[0]
                    
                    # Validate length
                    if data_len > 65535 or data_len < 1:
                        print(f"[!] Invalid packet length from {username}: {data_len}")
                        break
                    
                    # Receive encrypted data
                    encrypted_data = b''
                    while len(encrypted_data) < data_len:
                        chunk = client_socket.recv(data_len - len(encrypted_data))
                        if not chunk:
                            break
                        encrypted_data += chunk
                    
                    if len(encrypted_data) < data_len:
                        print(f"[!] Incomplete data from {username}")
                        break
                    
                    # Decrypt
                    try:
                        packet_type, decrypted_data = decrypt_packet(encrypted_data)
                    except Exception as e:
                        print(f"[!] Decryption failed for {username}: {e}")
                        break
                    
                    # Handle different packet types
                    if packet_type == PACKET_DATA:
                        # Check rate limit
                        allowed, remaining, rate = limiter.allow(len(decrypted_data))
                        
                        if not allowed:
                            print(f"[!] {username} rate limited (remaining: {remaining} bytes)")
                            # Send error or disconnect
                            break
                        
                        # Update stats
                        with self.stats_lock:
                            self.stats['total_bytes'] += len(decrypted_data)
                        client_info['bytes_sent'] += len(decrypted_data)
                        
                        # Analyze traffic
                        self.traffic_analyzer.analyze_packet(
                            decrypted_data, user_id, direction='out'
                        )
                        
                        # Forward packet to network
                        self._forward_packet(decrypted_data, client_socket, user_id)
                        
                    elif packet_type == PACKET_AUTH:
                        # Re-authentication (not implemented in phase 1)
                        pass
                        
                    elif packet_type == PACKET_CONTROL:
                        # Control packet (keep-alive, etc.)
                        self._handle_control_packet(decrypted_data, client_socket)
                        
                except socket.timeout:
                    continue
                except socket.error as e:
                    print(f"[!] Socket error for {username}: {e}")
                    break
                except Exception as e:
                    print(f"[!] Error processing packet from {username}: {e}")
                    break
            
        except Exception as e:
            print(f"[!] Error handling client {client_addr}: {e}")
        finally:
            # Clean up
            self._cleanup_client(client_socket)
    
    def _forward_packet(self, packet, client_socket, user_id):
        """
        Forward packet to destination with NAT.
        """
        try:
            # Parse packet
            ip_info = PacketParser.parse_ip_header(packet)
            if not ip_info:
                return
            
            # Check if destination is local (TUN network)
            try:
                dest_ip = ip_info['dst_ip']
                if dest_ip.startswith('10.0.'):  # VPN network
                    # For local VPN network, forward through TUN
                    write_tun_packet(self.tun_fd, packet)
                    return
            except:
                pass
            
            # NAT the packet
            transport_info = PacketParser.parse_tcp_udp_header(packet, ip_info['ihl'])
            if transport_info:
                src_port = transport_info['src_port']
                dst_port = transport_info['dst_port']
                
                # Check if we already have a NAT entry
                # (For simplicity, we create new entries per packet)
                # In production, you'd track TCP connections
                try:
                    # Create NAT mapping
                    assigned_port = self.nat_table.add_entry(
                        client_ip=ip_info['src_ip'],
                        client_port=src_port,
                        dest_ip=ip_info['dst_ip'],
                        dest_port=dst_port,
                        client_socket=client_socket,
                        client_id=user_id
                    )
                    
                    # Modify packet
                    # Change source IP to server's TUN IP
                    modified_packet = PacketParser.modify_ip_addresses(
                        packet,
                        new_src_ip=Config.TUN_SERVER_IP
                    )
                    
                    # Change source port
                    modified_packet = PacketParser.modify_tcp_udp_ports(
                        modified_packet,
                        ip_info['ihl'],
                        new_src_port=assigned_port
                    )
                    
                    # Send packet to destination
                    dest_ip = ip_info['dst_ip']
                    dest_port = dst_port
                    
                    # Create socket to forward
                    proto = socket.SOCK_STREAM if ip_info['protocol'] == 6 else socket.SOCK_DGRAM
                    forward_socket = socket.socket(socket.AF_INET, proto)
                    
                    if ip_info['protocol'] == 6:  # TCP
                        try:
                            forward_socket.connect((dest_ip, dest_port))
                            forward_socket.send(modified_packet)
                        except Exception as e:
                            print(f"TCP forward error: {e}")
                        finally:
                            forward_socket.close()
                    else:  # UDP
                        forward_socket.sendto(modified_packet, (dest_ip, dest_port))
                        forward_socket.close()
                        
                except Exception as e:
                    print(f"NAT error: {e}")
            else:
                # Non-TCP/UDP packet
                write_tun_packet(self.tun_fd, packet)
                
        except Exception as e:
            print(f"Forward error: {e}")
    
    def _handle_control_packet(self, data, client_socket):
        """
        Handle control packets (keep-alive, etc.)
        """
        try:
            # Simple keep-alive response
            if data == b'ping':
                client_socket.send(b'pong')
        except:
            pass
    
    def _tun_reader_loop(self):
        """
        Thread that reads packets from TUN and sends to clients.
        """
        print("[*] TUN reader thread started")
        
        while self.running:
            try:
                # Read packet from TUN
                packet = read_tun_packet(self.tun_fd)
                if not packet:
                    time.sleep(0.01)
                    continue
                
                # Parse packet to find destination
                ip_info = PacketParser.parse_ip_header(packet)
                if not ip_info:
                    continue
                
                # Check if this is a response to a client
                # Look up in NAT table
                transport_info = PacketParser.parse_tcp_udp_header(packet, ip_info['ihl'])
                if transport_info:
                    src_ip = ip_info['src_ip']
                    src_port = transport_info['src_port']
                    dst_ip = ip_info['dst_ip']
                    dst_port = transport_info['dst_port']
                    
                    # Look up NAT mapping
                    result = self.nat_table.lookup(src_ip, src_port, dst_ip, dst_port)
                    if result:
                        client_ip, client_port, client_socket, user_id = result
                        
                        # Modify packet: change destination back to client
                        modified_packet = PacketParser.modify_ip_addresses(
                            packet,
                            new_dst_ip=client_ip
                        )
                        
                        modified_packet = PacketParser.modify_tcp_udp_ports(
                            modified_packet,
                            ip_info['ihl'],
                            new_dst_port=client_port
                        )
                        
                        # Encrypt and send to client
                        encrypted = encrypt_packet(PACKET_DATA, modified_packet)
                        try:
                            # Send length
                            length = len(encrypted)
                            client_socket.send(struct.pack('!I', length))
                            client_socket.send(encrypted)
                            
                            # Update stats
                            with self.stats_lock:
                                self.stats['total_bytes'] += len(modified_packet)
                            
                            # Analyze traffic
                            self.traffic_analyzer.analyze_packet(
                                modified_packet, user_id, direction='in'
                            )
                        except Exception as e:
                            print(f"Error sending to client: {e}")
                            
            except Exception as e:
                if self.running:
                    print(f"TUN reader error: {e}")
                time.sleep(0.1)
    
    def _cleanup_client(self, client_socket):
        """
        Clean up client resources.
        """
        with self.client_lock:
            if client_socket in self.clients:
                client_info = self.clients[client_socket]
                username = client_info.get('username', 'unknown')
                print(f"[-] {username} disconnected")
                
                # Remove from clients
                del self.clients[client_socket]
                self.stats['active_connections'] = len(self.clients)
                
                # Close socket
                try:
                    client_socket.close()
                except:
                    pass
    
    def _stats_logger_loop(self):
        """Thread that logs statistics periodically."""
        while self.running:
            time.sleep(60)  # Every minute
            
            with self.stats_lock:
                active = self.stats['active_connections']
                total = self.stats['total_connections']
                bytes_tx = self.stats['total_bytes']
                uptime = time.time() - self.stats['start_time']
                
                print(f"\n[STATS] Active: {active}, Total: {total}, "
                      f"Traffic: {bytes_tx/1024/1024:.2f} MB, "
                      f"Uptime: {uptime/60:.0f} min")

def main():
    """Main entry point."""
    # Handle Ctrl+C gracefully
    def signal_handler(sig, frame):
        print("\n\nReceived Ctrl+C, shutting down...")
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    
    # Start server
    server = VPNServer()
    try:
        server.start()
    except KeyboardInterrupt:
        print("\nShutting down...")
    except Exception as e:
        print(f"Fatal error: {e}")
        sys.exit(1)

if __name__ == "__main__":
    main()