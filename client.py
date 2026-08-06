#!/usr/bin/env python3
# client.py - VPN Client (Cross-Platform)

import socket
import struct
import threading
import time
import sys
import signal
import os
import platform

# Try to import TUN module
try:
    from tun import create_tun_interface, configure_tun_interface, read_tun_packet, write_tun_packet
except:
    print("Warning: TUN module not available on this platform")
    # Create dummy functions for testing without TUN
    def create_tun_interface(name=None): return None
    def configure_tun_interface(name=None, ip=None, server_mode=False): pass
    def read_tun_packet(fd): return b''
    def write_tun_packet(fd, packet): return False

from encryption import encrypt_packet, decrypt_packet, PACKET_DATA, PACKET_AUTH, PACKET_CONTROL
from auth import ClientAuth

# Check platform
IS_WINDOWS = platform.system() == 'Windows'

class VPNClient:
    """
    VPN Client - Cross-Platform
    """
    
    def __init__(self, server_host=None, server_port=None):
        # For Windows, you need to specify the server's IP manually
        if server_host is None:
            if IS_WINDOWS:
                print("=" * 60)
                print("WINDOWS VPN CLIENT")
                print("=" * 60)
                print("Please enter your Ubuntu VM's IP address")
                print("On Ubuntu VM, run: ip addr show | grep inet")
                server_host = input("Server IP (e.g., 192.168.1.100): ").strip()
                if not server_host:
                    server_host = '192.168.1.100'
            else:
                server_host = '127.0.0.1'
        
        self.server_host = server_host
        self.server_port = server_port or 8080
        
        # Components
        self.tun_fd = None
        self.server_socket = None
        self.running = True
        self.authenticated = False
        self.mock_count = 0
        
        # Stats
        self.stats = {
            'bytes_sent': 0,
            'bytes_received': 0,
            'packets_sent': 0,
            'packets_received': 0,
            'start_time': time.time()
        }
        self.stats_lock = threading.Lock()
        
        print(f"Server: {self.server_host}:{self.server_port}")
    
    def start(self):
        """Start the VPN client."""
        print("=" * 60)
        print("VPN CLIENT STARTING")
        print(f"Platform: {platform.system()}")
        print("=" * 60)
        
        # Step 1: Connect to server
        print(f"\n[1/3] Connecting to server {self.server_host}:{self.server_port}...")
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.settimeout(5.0)  # Set timeout for operations
            self.server_socket.connect((self.server_host, self.server_port))
            self.server_socket.settimeout(None)  # Remove timeout after connect
            print(f"✓ Connected to server")
        except Exception as e:
            print(f"✗ Failed to connect to server: {e}")
            print(f"  Make sure server is running and IP is correct")
            print(f"  Server IP: {self.server_host}")
            return
        
        # Step 2: Authenticate
        print("\n[2/3] Authenticating...")
        username = input("Username: ").strip()
        password = input("Password: ").strip()
        
        auth_result = ClientAuth.authenticate(self.server_socket, username, password)
        if not auth_result:
            print("✗ Authentication failed")
            self.stop()
            return
        
        self.authenticated = True
        print("✓ Authentication successful")
        
        # Step 3: Start packet forwarding
        print("\n[3/3] Starting packet forwarding...")
        
        if IS_WINDOWS:
            print("  On Windows, TUN/TAP support requires additional setup")
            print("  Please install TAP-Windows driver from OpenVPN")
            print("  https://openvpn.net/community-downloads/")
            print("\n  For now, running in 'mock' mode (no TUN)")
            print("  This will only test the TCP connection")
            
            # Run in mock mode - just test connection
            self._mock_mode()
        else:
            # Create TUN interface
            try:
                self.tun_fd = create_tun_interface('tun0')
                configure_tun_interface('tun0', '10.0.0.2')
                
                # Start TUN reader thread
                tun_thread = threading.Thread(target=self._tun_reader_loop, daemon=True)
                tun_thread.start()
                print("✓ TUN reader started")
            except Exception as e:
                print(f"✗ Failed to setup TUN: {e}")
                print("  Running in mock mode (no TUN)")
                self._mock_mode()
        
        # Start server reader (main thread)
        print("\n" + "=" * 60)
        print("VPN CLIENT READY!")
        print(f"  - Server: {self.server_host}:{self.server_port}")
        print("=" * 60)
        print("\nPress Ctrl+C to disconnect\n")
        
        self._server_reader_loop()
    
    def _mock_mode(self):
        """Run in mock mode - just test connection without TUN."""
        print("\n[MOCK MODE] Running without TUN interface")
        print("  Sending test packets to server...")
        
        def mock_send():
            count = 0
            while self.running and self.authenticated:
                try:
                    time.sleep(10)
                    count += 1
                    test_data = f"MOCK_PING_{count}".encode()
                    
                    # Encrypt the test data
                    try:
                        encrypted = encrypt_packet(PACKET_CONTROL, test_data)
                        
                        # Send to server
                        length = len(encrypted)
                        self.server_socket.send(struct.pack('!I', length))
                        self.server_socket.send(encrypted)
                        
                        with self.stats_lock:
                            self.stats['packets_sent'] += 1
                        
                        print(f"  ✓ Sent mock packet #{count} ({len(test_data)} bytes)")
                        
                    except Exception as e:
                        print(f"  ✗ Failed to send mock packet: {e}")
                        break
                        
                except Exception as e:
                    print(f"  ✗ Mock send error: {e}")
                    break
        
        mock_thread = threading.Thread(target=mock_send, daemon=True)
        mock_thread.start()
        print("  Mock sender started")
    
    def _tun_reader_loop(self):
        """Thread that reads packets from TUN and sends to server."""
        print("[*] TUN reader thread started")
        
        while self.running and self.authenticated:
            try:
                packet = read_tun_packet(self.tun_fd)
                if not packet:
                    time.sleep(0.01)
                    continue
                
                encrypted = encrypt_packet(PACKET_DATA, packet)
                try:
                    length = len(encrypted)
                    self.server_socket.send(struct.pack('!I', length))
                    self.server_socket.send(encrypted)
                    
                    with self.stats_lock:
                        self.stats['bytes_sent'] += len(packet)
                        self.stats['packets_sent'] += 1
                except (socket.error, BrokenPipeError):
                    print("[!] Connection to server lost")
                    self.stop()
                    break
            except Exception as e:
                if self.running:
                    print(f"[!] TUN reader error: {e}")
                time.sleep(0.1)
    
    def _server_reader_loop(self):
        """Main thread that reads packets from server."""
        print("[*] Server reader loop started")
        
        while self.running and self.authenticated:
            try:
                # Set a timeout to check if we're still connected
                self.server_socket.settimeout(10.0)
                
                # Receive packet length
                length_bytes = self.server_socket.recv(4)
                if not length_bytes:
                    print("[!] Server disconnected (no data)")
                    break
                
                data_len = struct.unpack('!I', length_bytes)[0]
                
                if data_len > 65535 or data_len < 1:
                    print(f"[!] Invalid packet length: {data_len}")
                    continue
                
                # Receive encrypted data
                encrypted_data = b''
                while len(encrypted_data) < data_len:
                    chunk = self.server_socket.recv(data_len - len(encrypted_data))
                    if not chunk:
                        break
                    encrypted_data += chunk
                
                if len(encrypted_data) < data_len:
                    print("[!] Incomplete data from server")
                    break
                
                # Decrypt
                try:
                    packet_type, decrypted_data = decrypt_packet(encrypted_data)
                    
                    with self.stats_lock:
                        self.stats['packets_received'] += 1
                        self.stats['bytes_received'] += len(decrypted_data)
                    
                    print(f"  ↺ Received: type={packet_type}, size={len(decrypted_data)} bytes")
                    
                except Exception as e:
                    print(f"[!] Decryption failed: {e}")
                    continue
                
                # Handle different packet types
                if packet_type == PACKET_DATA:
                    if self.tun_fd:
                        write_tun_packet(self.tun_fd, decrypted_data)
                        print(f"  ↺ Data packet written to TUN")
                    else:
                        print(f"  ↺ Data packet (mock mode): {len(decrypted_data)} bytes")
                        
                elif packet_type == PACKET_CONTROL:
                    self._handle_control_packet(decrypted_data)
                    
                elif packet_type == PACKET_AUTH:
                    print(f"  ↺ Auth packet received")
                    
            except socket.timeout:
                # Timeout is normal - just continue
                continue
            except socket.error as e:
                if self.running:
                    print(f"[!] Socket error: {e}")
                break
            except Exception as e:
                if self.running:
                    print(f"[!] Server reader error: {e}")
                break
        
        if self.running:
            print("[*] Server reader loop ended, disconnecting...")
            self.stop()
    
    def _handle_control_packet(self, data):
        """Handle control packets from server."""
        try:
            if data == b'pong':
                print("  ✓ Received pong")
            elif data.startswith(b'MOCK_PONG'):
                # Extract the count
                parts = data.decode().split('_')
                if len(parts) >= 3:
                    count = parts[2]
                    print(f"  ✓ Received mock pong #{count}")
                else:
                    print(f"  ✓ Received mock pong: {data.decode()}")
            elif data == b'disconnect':
                print("[!] Server requested disconnect")
                self.stop()
            else:
                print(f"  ↺ Control packet: {data[:50]}...")
        except Exception as e:
            print(f"  ✗ Error handling control packet: {e}")
    
    def stop(self):
        """Stop the client cleanly."""
        print("\n[*] Shutting down client...")
        self.running = False
        
        if self.server_socket:
            try:
                self.server_socket.close()
            except:
                pass
        
        elapsed = time.time() - self.stats['start_time']
        sent = self.stats['bytes_sent']
        recv = self.stats['bytes_received']
        pkts_sent = self.stats['packets_sent']
        pkts_recv = self.stats['packets_received']
        
        print(f"\n[STATS]")
        print(f"  Packets Sent: {pkts_sent}")
        print(f"  Packets Received: {pkts_recv}")
        print(f"  Bytes Sent: {sent/1024/1024:.2f} MB")
        print(f"  Bytes Received: {recv/1024/1024:.2f} MB")
        print(f"  Duration: {elapsed/60:.1f} min")
        
        print("[*] Client stopped")

def main():
    """Main entry point."""
    def signal_handler(sig, frame):
        print("\n\nReceived Ctrl+C, disconnecting...")
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    
    # Get server info
    print("=" * 60)
    print("VPN CLIENT SETUP")
    print("=" * 60)
    print("On Ubuntu VM, run: ip addr show | grep inet")
    print("Look for the IP address (e.g., 192.168.x.x)")
    print("=" * 60)
    
    server_host = input("Server IP (Ubuntu VM IP): ").strip()
    if not server_host:
        print("No IP entered. Using default 192.168.134.130")
        server_host = '192.168.134.130'
    
    server_port = input("Server port (default: 8080): ").strip()
    if not server_port:
        server_port = '8080'
    try:
        server_port = int(server_port)
    except ValueError:
        server_port = 8080
    
    # Start client
    client = VPNClient(server_host, server_port)
    try:
        client.start()
    except KeyboardInterrupt:
        print("\nDisconnecting...")
    except Exception as e:
        print(f"Fatal error: {e}")
        sys.exit(1)
    
    client.stop()

if __name__ == "__main__":
    main()