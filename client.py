#!/usr/bin/env python3
# client.py - VPN Client with direct TUN reading

import socket
import struct
import threading
import time
import sys
import signal
import os
import subprocess
import select
import fcntl

from client_config import Config
from encryption import encrypt_packet, decrypt_packet, PACKET_DATA, PACKET_AUTH, PACKET_CONTROL
from auth import ClientAuth

class VPNClient:
    def __init__(self, server_host=None, server_port=None):
        self.server_host = server_host or Config.SERVER_HOST
        self.server_port = server_port or Config.SERVER_PORT
        
        self.tun_fd = None
        self.server_socket = None
        self.running = True
        self.authenticated = False
        
        self.stats = {
            'bytes_sent': 0,
            'bytes_received': 0,
            'packets_sent': 0,
            'packets_received': 0,
            'start_time': time.time()
        }
        self.stats_lock = threading.Lock()
        
        print(f"Server: {self.server_host}:{self.server_port}")
    
    def _create_tun(self):
        """Create TUN interface using direct ioctl."""
        print("  Creating TUN interface...")
        
        try:
            # Step 1: Open TUN device
            tun_fd = os.open("/dev/net/tun", os.O_RDWR)
            print(f"  ✓ Opened /dev/net/tun, FD: {tun_fd}")
            
            # Step 2: Configure TUN interface
            TUNSETIFF = 0x400454ca
            IFF_TUN = 0x0001
            IFF_NO_PI = 0x1000
            
            # Create the interface
            iface = struct.pack("16sH", b"tun0", IFF_TUN | IFF_NO_PI)
            fcntl.ioctl(tun_fd, TUNSETIFF, iface)
            print(f"  ✓ Created TUN interface: tun0")
            
            # Step 3: Configure IP and bring UP
            subprocess.run("sudo ip addr add 10.0.0.2/24 dev tun0 2>/dev/null || true", shell=True)
            subprocess.run("sudo ip link set tun0 up", shell=True)
            
            # Step 4: Add route (only for VPN network, not default)
            subprocess.run("sudo ip route add 10.0.0.0/24 dev tun0 2>/dev/null || true", shell=True)
            
            # Step 5: Remove default route via tun0 if it exists
            subprocess.run("sudo ip route del default via 10.0.0.1 dev tun0 2>/dev/null || true", shell=True)
            
            print(f"  ✓ TUN ready! FD: {tun_fd}")
            return tun_fd
            
        except Exception as e:
            print(f"  ✗ Failed to create TUN: {e}")
            raise
    
    def start(self):
        """Start the VPN client."""
        print("=" * 60)
        print("VPN CLIENT STARTING")
        print("=" * 60)
        
        # Step 1: Connect
        print(f"\n[1/4] Connecting to server {self.server_host}:{self.server_port}...")
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.connect((self.server_host, self.server_port))
            print(f"✓ Connected to server")
        except Exception as e:
            print(f"✗ Failed to connect: {e}")
            return
        
        # Step 2: Authenticate
        print("\n[2/4] Authenticating...")
        username = input("Username: ").strip()
        password = input("Password: ").strip()
        
        auth_result = ClientAuth.authenticate(self.server_socket, username, password)
        if not auth_result:
            print("✗ Authentication failed")
            self.stop()
            return
        
        self.authenticated = True
        print("✓ Authentication successful")
        
        # Step 3: Create TUN
        print("\n[3/4] Creating TUN interface...")
        try:
            self.tun_fd = self._create_tun()
            print("✓ TUN interface ready!")
            print(f"  IP: 10.0.0.2")
            print(f"  FD: {self.tun_fd}")
        except Exception as e:
            print(f"✗ Failed to create TUN: {e}")
            return
        
        # Step 4: Start forwarding
        print("\n[4/4] Starting packet forwarding...")
        
        # Start TUN reader thread
        tun_thread = threading.Thread(target=self._tun_reader_loop, daemon=True)
        tun_thread.start()
        print("✓ TUN reader started")
        
        # Start server reader (main)
        print("\n" + "=" * 60)
        print("VPN CLIENT READY!")
        print(f"  - Server: {self.server_host}:{self.server_port}")
        print(f"  - TUN IP: 10.0.0.2")
        print("  - Test: ping -I tun0 10.0.0.1")
        print("=" * 60)
        print("\nPress Ctrl+C to disconnect\n")
        
        self._server_reader_loop()
    
    def _tun_reader_loop(self):
        """Read from TUN, send to server."""
        print(f"[*] TUN reader thread started (FD: {self.tun_fd})")
        
        while self.running and self.authenticated:
            try:
                # Use select to wait for TUN data
                rlist, _, _ = select.select([self.tun_fd], [], [], 1.0)
                
                if self.tun_fd in rlist:
                    # Read packet from TUN
                    packet = os.read(self.tun_fd, 65535)
                    
                    if packet and len(packet) > 0:
                        print(f"  → TUN packet: {len(packet)} bytes")
                        
                        # Encrypt
                        encrypted = encrypt_packet(PACKET_DATA, packet)
                        
                        # Send to server
                        try:
                            length = len(encrypted)
                            self.server_socket.send(struct.pack('!I', length))
                            self.server_socket.send(encrypted)
                            
                            with self.stats_lock:
                                self.stats['bytes_sent'] += len(packet)
                                self.stats['packets_sent'] += 1
                                
                        except (socket.error, BrokenPipeError) as e:
                            print(f"[!] Send error: {e}")
                            self.stop()
                            break
                    else:
                        time.sleep(0.01)
                        
            except Exception as e:
                if self.running:
                    print(f"[!] TUN error: {e}")
                time.sleep(0.1)
        
        print("[*] TUN reader stopped")
    
    def _server_reader_loop(self):
        """Read from server, write to TUN."""
        print("[*] Server reader started")
        
        while self.running and self.authenticated:
            try:
                self.server_socket.settimeout(5.0)
                
                # Receive length
                length_bytes = self.server_socket.recv(4)
                if not length_bytes:
                    print("[!] Server disconnected")
                    break
                
                data_len = struct.unpack('!I', length_bytes)[0]
                
                if data_len > 65535 or data_len < 1:
                    continue
                
                # Receive data
                encrypted_data = b''
                while len(encrypted_data) < data_len:
                    chunk = self.server_socket.recv(data_len - len(encrypted_data))
                    if not chunk:
                        break
                    encrypted_data += chunk
                
                if len(encrypted_data) < data_len:
                    break
                
                # Decrypt
                packet_type, decrypted_data = decrypt_packet(encrypted_data)
                
                if packet_type == PACKET_DATA:
                    # Write to TUN
                    os.write(self.tun_fd, decrypted_data)
                    
                    with self.stats_lock:
                        self.stats['bytes_received'] += len(decrypted_data)
                        self.stats['packets_received'] += 1
                        
                elif packet_type == PACKET_CONTROL:
                    if decrypted_data == b'pong':
                        print("  ✓ Received pong")
                    elif decrypted_data.startswith(b'MOCK_PONG'):
                        print(f"  ✓ {decrypted_data.decode()}")
                        
            except socket.timeout:
                continue
            except socket.error as e:
                print(f"[!] Socket error: {e}")
                break
            except Exception as e:
                if self.running:
                    print(f"[!] Server error: {e}")
                break
        
        if self.running:
            self.stop()
    
    def stop(self):
        """Stop client."""
        print("\n[*] Shutting down...")
        self.running = False
        
        if self.server_socket:
            try:
                self.server_socket.close()
            except:
                pass
        
        if self.tun_fd:
            try:
                os.close(self.tun_fd)
            except:
                pass
        
        elapsed = time.time() - self.stats['start_time']
        print(f"\n[STATS] Sent: {self.stats['bytes_sent']/1024/1024:.2f} MB, "
              f"Received: {self.stats['bytes_received']/1024/1024:.2f} MB, "
              f"Packets Sent: {self.stats['packets_sent']}, "
              f"Packets Recv: {self.stats['packets_received']}, "
              f"Duration: {elapsed/60:.1f} min")
        print("[*] Client stopped")

def main():
    def signal_handler(sig, frame):
        print("\n\nDisconnecting...")
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    
    server_host = input("Server IP (default: 192.168.134.130): ").strip()
    if not server_host:
        server_host = '192.168.134.130'
    
    client = VPNClient(server_host)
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