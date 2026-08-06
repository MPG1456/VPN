#!/usr/bin/env python3
# client.py - VPN Client

import socket
import struct
import threading
import time
import sys
import signal
import os
from config import Config
from encryption import encrypt_packet, decrypt_packet, PACKET_DATA, PACKET_AUTH, PACKET_CONTROL
from tun import create_tun_interface, configure_tun_interface, read_tun_packet, write_tun_packet
from auth import ClientAuth

class VPNClient:
    """
    VPN Client.
    
    Handles:
    1. TUN interface creation
    2. Connection to server
    3. Authentication
    4. Packet forwarding between TUN and server
    """
    
    def __init__(self, server_host=None, server_port=None):
        self.server_host = server_host or '127.0.0.1'
        self.server_port = server_port or Config.SERVER_PORT
        
        # Components
        self.tun_fd = None
        self.server_socket = None
        self.running = True
        self.authenticated = False
        
        # Stats
        self.stats = {
            'bytes_sent': 0,
            'bytes_received': 0,
            'start_time': time.time()
        }
        self.stats_lock = threading.Lock()
    
    def start(self):
        """Start the VPN client."""
        print("=" * 60)
        print("VPN CLIENT STARTING")
        print("=" * 60)
        
        # Step 1: Create TUN interface
        print("\n[1/4] Creating TUN interface...")
        try:
            self.tun_fd = create_tun_interface(Config.TUN_INTERFACE_NAME)
            configure_tun_interface(
                Config.TUN_INTERFACE_NAME,
                Config.TUN_CLIENT_IP
            )
            print(f"✓ TUN interface ready (IP: {Config.TUN_CLIENT_IP})")
        except Exception as e:
            print(f"✗ Failed to create TUN interface: {e}")
            print("  Make sure you have permission: sudo chmod 666 /dev/net/tun")
            return
        
        # Step 2: Connect to server
        print(f"\n[2/4] Connecting to server {self.server_host}:{self.server_port}...")
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.connect((self.server_host, self.server_port))
            print(f"✓ Connected to server")
        except Exception as e:
            print(f"✗ Failed to connect to server: {e}")
            self.stop()
            return
        
        # Step 3: Authenticate
        print("\n[3/4] Authenticating...")
        username = input("Username: ").strip()
        password = input("Password: ").strip()
        
        auth_result = ClientAuth.authenticate(self.server_socket, username, password)
        if not auth_result:
            print("✗ Authentication failed")
            self.stop()
            return
        
        self.authenticated = True
        print("✓ Authentication successful")
        
        # Step 4: Start packet forwarding
        print("\n[4/4] Starting packet forwarding...")
        
        # Start TUN reader thread
        tun_thread = threading.Thread(target=self._tun_reader_loop, daemon=True)
        tun_thread.start()
        print("✓ TUN reader started")
        
        # Start server reader (main thread)
        print("\n" + "=" * 60)
        print("VPN CLIENT READY!")
        print(f"  - TUN: {Config.TUN_INTERFACE_NAME} ({Config.TUN_CLIENT_IP})")
        print(f"  - Server: {self.server_host}:{self.server_port}")
        print("=" * 60)
        print("\nPress Ctrl+C to disconnect\n")
        
        self._server_reader_loop()
    
    def stop(self):
        """Stop the client cleanly."""
        print("\n[*] Shutting down client...")
        self.running = False
        
        if self.server_socket:
            try:
                self.server_socket.close()
            except:
                pass
        
        # Clean up TUN interface
        # delete_tun_interface(Config.TUN_INTERFACE_NAME)
        
        # Print final stats
        elapsed = time.time() - self.stats['start_time']
        sent = self.stats['bytes_sent']
        recv = self.stats['bytes_received']
        print(f"\n[STATS] Sent: {sent/1024/1024:.2f} MB, Received: {recv/1024/1024:.2f} MB, "
              f"Duration: {elapsed/60:.1f} min")
        
        print("[*] Client stopped")
    
    def _tun_reader_loop(self):
        """
        Thread that reads packets from TUN and sends to server.
        """
        print("[*] TUN reader thread started")
        
        while self.running and self.authenticated:
            try:
                # Read packet from TUN
                packet = read_tun_packet(self.tun_fd)
                if not packet:
                    time.sleep(0.01)
                    continue
                
                # Encrypt packet
                encrypted = encrypt_packet(PACKET_DATA, packet)
                
                # Send to server
                try:
                    # Send length first (4 bytes)
                    length = len(encrypted)
                    self.server_socket.send(struct.pack('!I', length))
                    
                    # Send encrypted data
                    self.server_socket.send(encrypted)
                    
                    # Update stats
                    with self.stats_lock:
                        self.stats['bytes_sent'] += len(packet)
                        
                except (socket.error, BrokenPipeError):
                    print("[!] Connection to server lost")
                    self.stop()
                    break
                    
            except Exception as e:
                if self.running:
                    print(f"[!] TUN reader error: {e}")
                time.sleep(0.1)
    
    def _server_reader_loop(self):
        """
        Main thread that reads packets from server and writes to TUN.
        """
        print("[*] Server reader loop started")
        
        while self.running and self.authenticated:
            try:
                # Receive packet length
                length_bytes = self.server_socket.recv(4)
                if not length_bytes:
                    print("[!] Server disconnected")
                    break
                
                data_len = struct.unpack('!I', length_bytes)[0]
                
                # Validate length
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
                except Exception as e:
                    print(f"[!] Decryption failed: {e}")
                    continue
                
                # Handle different packet types
                if packet_type == PACKET_DATA:
                    # Write to TUN interface
                    write_tun_packet(self.tun_fd, decrypted_data)
                    
                    # Update stats
                    with self.stats_lock:
                        self.stats['bytes_received'] += len(decrypted_data)
                        
                elif packet_type == PACKET_CONTROL:
                    # Control packet
                    self._handle_control_packet(decrypted_data)
                    
            except socket.timeout:
                continue
            except socket.error as e:
                print(f"[!] Socket error: {e}")
                break
            except Exception as e:
                if self.running:
                    print(f"[!] Server reader error: {e}")
                break
        
        if self.running:
            self.stop()
    
    def _handle_control_packet(self, data):
        """
        Handle control packets from server.
        """
        if data == b'pong':
            # Keep-alive response
            pass
        elif data == b'disconnect':
            print("[!] Server requested disconnect")
            self.stop()

def main():
    """Main entry point."""
    # Handle Ctrl+C gracefully
    def signal_handler(sig, frame):
        print("\n\nReceived Ctrl+C, disconnecting...")
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    
    # Get server info
    server_host = input("Server IP (default: 127.0.0.1): ").strip() or '127.0.0.1'
    server_port = input("Server port (default: 8080): ").strip() or '8080'
    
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