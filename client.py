#!/usr/bin/env python3
# client.py - VPN Client (Ubuntu VM)

import socket
import struct
import threading
import time
import sys
import signal
import subprocess
from client_config import Config
from encryption import encrypt_packet, decrypt_packet, PACKET_DATA, PACKET_AUTH, PACKET_CONTROL
from tun import create_tun_interface, configure_tun_interface, read_tun_packet, write_tun_packet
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
    
    def start(self):
        print("=" * 60)
        print("VPN CLIENT STARTING")
        print("=" * 60)
        
        print(f"\n[1/4] Connecting to server {self.server_host}:{self.server_port}...")
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.connect((self.server_host, self.server_port))
            print(f"✓ Connected to server")
        except Exception as e:
            print(f"✗ Failed to connect: {e}")
            return
        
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
        
        print("\n[3/4] Creating TUN interface...")
        try:
            self.tun_fd = create_tun_interface('tun0')
            configure_tun_interface('tun0', '10.0.0.2')
            
            subprocess.run("sudo ip route add 10.0.0.0/24 dev tun0 2>/dev/null || true", shell=True)
            print("✓ TUN interface ready")
            
            print(f"  IP: 10.0.0.2")
            subprocess.run("ip link show tun0", shell=True)
            
        except Exception as e:
            print(f"✗ Failed to create TUN: {e}")
            return
        
        print("\n[4/4] Starting packet forwarding...")
        
        tun_thread = threading.Thread(target=self._tun_reader_loop, daemon=True)
        tun_thread.start()
        print("✓ TUN reader started")
        
        print("\n" + "=" * 60)
        print("VPN CLIENT READY!")
        print(f"  - Server: {self.server_host}:{self.server_port}")
        print(f"  - TUN IP: 10.0.0.2")
        print("  - Test: ping 10.0.0.1")
        print("  - NAT test: ping 8.8.8.8")
        print("=" * 60)
        print("\nPress Ctrl+C to disconnect\n")
        
        self._server_reader_loop()
    
    def _tun_reader_loop(self):
        print("[*] TUN reader started")
        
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
                    print("[!] Connection lost")
                    self.stop()
                    break
                    
            except Exception as e:
                if self.running:
                    print(f"[!] TUN error: {e}")
                time.sleep(0.1)
    
    def _server_reader_loop(self):
        print("[*] Server reader started")
        
        while self.running and self.authenticated:
            try:
                length_bytes = self.server_socket.recv(4)
                if not length_bytes:
                    print("[!] Server disconnected")
                    break
                
                data_len = struct.unpack('!I', length_bytes)[0]
                
                if data_len > 65535 or data_len < 1:
                    continue
                
                encrypted_data = b''
                while len(encrypted_data) < data_len:
                    chunk = self.server_socket.recv(data_len - len(encrypted_data))
                    if not chunk:
                        break
                    encrypted_data += chunk
                
                if len(encrypted_data) < data_len:
                    break
                
                packet_type, decrypted_data = decrypt_packet(encrypted_data)
                
                if packet_type == PACKET_DATA:
                    write_tun_packet(self.tun_fd, decrypted_data)
                    
                    with self.stats_lock:
                        self.stats['bytes_received'] += len(decrypted_data)
                        self.stats['packets_received'] += 1
                        
                elif packet_type == PACKET_CONTROL:
                    if decrypted_data == b'pong':
                        print("  ✓ Received pong")
                    elif decrypted_data.startswith(b'MOCK_PONG'):
                        print(f"  ✓ Received mock response")
                        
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
        print("\n[*] Shutting down...")
        self.running = False
        
        if self.server_socket:
            try:
                self.server_socket.close()
            except:
                pass
        
        if self.tun_fd:
            try:
                subprocess.run("sudo ip link delete tun0 2>/dev/null || true", shell=True)
            except:
                pass
        
        elapsed = time.time() - self.stats['start_time']
        print(f"\n[STATS] Sent: {self.stats['bytes_sent']/1024/1024:.2f} MB, "
              f"Received: {self.stats['bytes_received']/1024/1024:.2f} MB, "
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