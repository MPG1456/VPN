#!/usr/bin/env python3
# server.py - Main VPN Server

import socket
import threading
import time
import struct
import signal
import sys
import platform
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
    def __init__(self, host=None, port=None):
        self.host = host or '0.0.0.0'  # Listen on all interfaces
        self.port = port or Config.SERVER_PORT
        
        print(f"Server will listen on: {self.host}:{self.port}")
        print(f"Server IP (for clients to connect): {Config.SERVER_HOST}")
        
        # Components
        self.db = Database()
        self.auth_handler = AuthHandler(self.db)
        self.nat_table = NATTable()
        self.rate_limiter = GlobalRateLimiter()
        self.traffic_analyzer = TrafficAnalyzer(self.db)
        
        # Client tracking
        self.clients = {}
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
        print(f"Platform: {platform.system()}")
        print("=" * 60)
        
        # Print network info
        print("\n[INFO] Network Information:")
        print(f"  Server IP (for clients): {Config.SERVER_HOST}")
        print(f"  Server Port: {self.port}")
        print(f"  To find your IP on Ubuntu: ip addr show | grep inet")
        print("=" * 60)
        
        # Create TUN interface on server side
        print("\n[1/4] Setting up TUN interface...")
        try:
            self.tun_fd = create_tun_interface(self.tun_interface_name)
            configure_tun_interface(
                self.tun_interface_name,
                Config.TUN_SERVER_IP,
                server_mode=True
            )
            print(f"✓ TUN interface ready (IP: {Config.TUN_SERVER_IP})")
        except Exception as e:
            print(f"✗ Failed to set up TUN interface: {e}")
            print("  Continuing without TUN (server may still work)")
        
        # Start TCP server
        print("\n[2/4] Starting TCP server...")
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(50)
            print(f"✓ Server listening on {self.host}:{self.port}")
            print(f"  Clients should connect to: {Config.SERVER_HOST}:{self.port}")
        except Exception as e:
            print(f"✗ Failed to start server: {e}")
            return
        
        # Start TUN reader thread
        print("\n[3/4] Starting TUN reader...")
        if self.tun_fd:
            tun_thread = threading.Thread(target=self._tun_reader_loop, daemon=True)
            tun_thread.start()
            print("✓ TUN reader started")
        else:
            print("⚠ TUN reader disabled (no TUN interface)")
        
        # Start stats thread
        print("\n[4/4] Starting stats logger...")
        stats_thread = threading.Thread(target=self._stats_logger_loop, daemon=True)
        stats_thread.start()
        print("✓ Stats logger started")
        
        print("\n" + "=" * 60)
        print("SERVER READY!")
        print(f"  - TUN: {self.tun_interface_name} ({Config.TUN_SERVER_IP})")
        print(f"  - TCP: {self.host}:{self.port}")
        print(f"  - Client connect to: {Config.SERVER_HOST}:{self.port}")
        print("=" * 60)
        print("\nPress Ctrl+C to stop\n")
        
        # Main accept loop
        try:
            while self.running:
                try:
                    client_socket, client_addr = self.server_socket.accept()
                    print(f"\n[+] New connection from {client_addr[0]}:{client_addr[1]}")
                    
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
    
    def _handle_client(self, client_socket, client_addr):
        """Handle a single client connection."""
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
            
            print(f"[+] {username} connected (active: {len(self.clients)})")
            
            # Step 4: Process packets
            while self.running:
                try:
                    length_bytes = client_socket.recv(4)
                    if not length_bytes:
                        break
                    
                    data_len = struct.unpack('!I', length_bytes)[0]
                    
                    if data_len > 65535 or data_len < 1:
                        print(f"[!] Invalid packet length from {username}: {data_len}")
                        break
                    
                    encrypted_data = b''
                    while len(encrypted_data) < data_len:
                        chunk = client_socket.recv(data_len - len(encrypted_data))
                        if not chunk:
                            break
                        encrypted_data += chunk
                    
                    if len(encrypted_data) < data_len:
                        print(f"[!] Incomplete data from {username}")
                        break
                    
                    try:
                        packet_type, decrypted_data = decrypt_packet(encrypted_data)
                    except Exception as e:
                        print(f"[!] Decryption failed for {username}: {e}")
                        break
                    
                    if packet_type == PACKET_DATA:
                        allowed, remaining, rate = limiter.allow(len(decrypted_data))
                        
                        if not allowed:
                            print(f"[!] {username} rate limited")
                            break
                        
                        with self.stats_lock:
                            self.stats['total_bytes'] += len(decrypted_data)
                        client_info['bytes_sent'] += len(decrypted_data)
                        
                        self.traffic_analyzer.analyze_packet(
                            decrypted_data, user_id, direction='out'
                        )
                        
                        self._forward_packet(decrypted_data, client_socket, user_id)
                        
                    elif packet_type == PACKET_CONTROL:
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
            self._cleanup_client(client_socket)
    
    def _forward_packet(self, packet, client_socket, user_id):
        """Forward packet to destination with NAT."""
        try:
            ip_info = PacketParser.parse_ip_header(packet)
            if not ip_info:
                return
            
            # For now, just echo back the packet (testing)
            # In production, you'd forward to the internet
            print(f"  → Forwarding packet to {ip_info['dst_ip']}")
            
            # Send response back to client (echo for testing)
            encrypted = encrypt_packet(PACKET_DATA, packet)
            try:
                length = len(encrypted)
                client_socket.send(struct.pack('!I', length))
                client_socket.send(encrypted)
            except Exception as e:
                print(f"Error sending response: {e}")
                
        except Exception as e:
            print(f"Forward error: {e}")
    
    def _handle_control_packet(self, data, client_socket):
        """Handle control packets."""
        if data == b'ping':
            try:
                client_socket.send(b'pong')
            except:
                pass
        elif data.startswith(b'MOCK_PING'):
            response = b'MOCK_PONG_' + data[10:]
            encrypted = encrypt_packet(PACKET_CONTROL, response)
            try:
                length = len(encrypted)
                client_socket.send(struct.pack('!I', length))
                client_socket.send(encrypted)
            except:
                pass
    
    def _tun_reader_loop(self):
        """Thread that reads packets from TUN."""
        print("[*] TUN reader thread started")
        
        while self.running and self.tun_fd:
            try:
                packet = read_tun_packet(self.tun_fd)
                if not packet:
                    time.sleep(0.01)
                    continue
                
                # Here you'd send to clients
                # For now, just log
                # print(f"  ← TUN packet: {len(packet)} bytes")
                
            except Exception as e:
                if self.running:
                    print(f"TUN reader error: {e}")
                time.sleep(0.1)
    
    def _cleanup_client(self, client_socket):
        """Clean up client resources."""
        with self.client_lock:
            if client_socket in self.clients:
                client_info = self.clients[client_socket]
                username = client_info.get('username', 'unknown')
                print(f"[-] {username} disconnected")
                
                del self.clients[client_socket]
                self.stats['active_connections'] = len(self.clients)
                
                try:
                    client_socket.close()
                except:
                    pass
    
    def _stats_logger_loop(self):
        """Thread that logs statistics periodically."""
        while self.running:
            time.sleep(30)
            
            with self.stats_lock:
                active = self.stats['active_connections']
                total = self.stats['total_connections']
                bytes_tx = self.stats['total_bytes']
                uptime = time.time() - self.stats['start_time']
                
                print(f"\n[STATS] Active: {active}, Total: {total}, "
                      f"Traffic: {bytes_tx/1024/1024:.2f} MB, "
                      f"Uptime: {uptime/60:.0f} min")
    
    def stop(self):
        """Stop the server cleanly."""
        print("\n[*] Shutting down server...")
        self.running = False
        
        with self.client_lock:
            for client_socket in list(self.clients.keys()):
                try:
                    client_socket.close()
                except:
                    pass
            self.clients.clear()
        
        if self.server_socket:
            try:
                self.server_socket.close()
            except:
                pass
        
        print("[*] Server stopped")

def main():
    """Main entry point."""
    def signal_handler(sig, frame):
        print("\n\nReceived Ctrl+C, shutting down...")
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    
    # Print network info
    print("=" * 60)
    print("NETWORK INFORMATION")
    print("=" * 60)
    print("Your Ubuntu VM IP addresses:")
    import subprocess
    try:
        result = subprocess.run("ip addr show | grep inet", shell=True, capture_output=True, text=True)
        print(result.stdout)
    except:
        pass
    print("=" * 60)
    print(f"Server will listen on port {Config.SERVER_PORT}")
    print("Clients should connect to your VM's IP address")
    print("=" * 60)
    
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