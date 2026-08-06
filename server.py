#!/usr/bin/env python3
# server.py - Complete VPN Server with Auto-Configuration

import socket
import threading
import time
import struct
import signal
import sys
import platform
import subprocess
import os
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
        self.host = host or '0.0.0.0'
        self.port = port or Config.SERVER_PORT
        
        print(f"Server will listen on: {self.host}:{self.port}")
        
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
        self.tun_ip = Config.TUN_SERVER_IP
        self.tun_network = Config.TUN_NETWORK
        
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
    
    def _setup_tun_interface(self):
        """
        Completely set up TUN interface with all required configurations.
        This handles:
        1. Creating the TUN interface
        2. Assigning IP address
        3. Bringing it UP
        4. Adding routes
        5. Enabling IP forwarding
        6. Setting up NAT (MASQUERADE)
        7. Allowing forwarding in firewall
        """
        print("\n[1/5] Setting up TUN interface...")
        
        # Step 1: Create TUN interface
        try:
            self.tun_fd = create_tun_interface(self.tun_interface_name)
            print(f"✓ Created TUN interface: {self.tun_interface_name}")
        except Exception as e:
            print(f"✗ Failed to create TUN: {e}")
            return False
        
        # Step 2: Assign IP address
        try:
            cmd = f"sudo ip addr add {self.tun_ip}/24 dev {self.tun_interface_name} 2>/dev/null || true"
            subprocess.run(cmd, shell=True, check=True)
            print(f"✓ Assigned IP {self.tun_ip} to {self.tun_interface_name}")
        except Exception as e:
            print(f"⚠ IP assignment may already exist: {e}")
        
        # Step 3: Bring TUN UP
        try:
            cmd = f"sudo ip link set {self.tun_interface_name} up"
            subprocess.run(cmd, shell=True, check=True)
            print(f"✓ TUN interface is UP")
        except Exception as e:
            print(f"✗ Failed to bring TUN UP: {e}")
            return False
        
        # Step 4: Add route for VPN network
        try:
            cmd = f"sudo ip route add {self.tun_network} dev {self.tun_interface_name} 2>/dev/null || true"
            subprocess.run(cmd, shell=True, check=True)
            print(f"✓ Route added for {self.tun_network}")
        except Exception as e:
            print(f"⚠ Route may already exist: {e}")
        
        # Step 5: Enable IP forwarding
        try:
            # Enable immediately
            subprocess.run("sudo sysctl -w net.ipv4.ip_forward=1", shell=True, check=True)
            # Make permanent
            with open('/etc/sysctl.conf', 'a') as f:
                f.write('\n# VPN IP forwarding\nnet.ipv4.ip_forward=1\n')
            print(f"✓ IP forwarding enabled")
        except Exception as e:
            print(f"⚠ IP forwarding may already be enabled: {e}")
        
        # Step 6: Set up NAT (MASQUERADE)
        try:
            # Find the default network interface
            result = subprocess.run(
                "ip route | grep default | awk '{print $5}'", 
                shell=True, 
                capture_output=True, 
                text=True
            )
            default_iface = result.stdout.strip()
            
            if default_iface:
                # Add MASQUERADE rule
                cmd = f"sudo iptables -t nat -A POSTROUTING -s {self.tun_network} -o {default_iface} -j MASQUERADE 2>/dev/null || true"
                subprocess.run(cmd, shell=True, check=True)
                print(f"✓ NAT (MASQUERADE) configured on {default_iface}")
            else:
                print("⚠ Could not find default interface for NAT")
        except Exception as e:
            print(f"⚠ NAT configuration may already exist: {e}")
        
        # Step 7: Allow forwarding
        try:
            subprocess.run(f"sudo iptables -A FORWARD -i {self.tun_interface_name} -j ACCEPT 2>/dev/null || true", shell=True)
            subprocess.run(f"sudo iptables -A FORWARD -o {self.tun_interface_name} -j ACCEPT 2>/dev/null || true", shell=True)
            print(f"✓ Forwarding allowed for {self.tun_interface_name}")
        except Exception as e:
            print(f"⚠ Forwarding rules may already exist: {e}")
        
        # Step 8: Show final status
        print("\n[STATUS] TUN Interface:")
        try:
            result = subprocess.run(f"ip link show {self.tun_interface_name}", shell=True, capture_output=True, text=True)
            print(f"  {result.stdout.strip()}")
        except:
            pass
        
        try:
            result = subprocess.run(f"ip addr show {self.tun_interface_name} | grep inet", shell=True, capture_output=True, text=True)
            print(f"  {result.stdout.strip()}")
        except:
            pass
        
        try:
            result = subprocess.run(f"ip route show | grep {self.tun_interface_name}", shell=True, capture_output=True, text=True)
            if result.stdout:
                print(f"  Routes: {result.stdout.strip()}")
        except:
            pass
        
        print(f"\n✓ TUN setup complete!")
        return True
    
    def _cleanup_tun_interface(self):
        """Clean up TUN interface and remove rules."""
        print("\n[*] Cleaning up TUN interface...")
        
        try:
            # Remove NAT rule
            default_iface = subprocess.run(
                "ip route | grep default | awk '{print $5}'", 
                shell=True, 
                capture_output=True, 
                text=True
            ).stdout.strip()
            
            if default_iface:
                subprocess.run(
                    f"sudo iptables -t nat -D POSTROUTING -s {self.tun_network} -o {default_iface} -j MASQUERADE 2>/dev/null || true",
                    shell=True
                )
        except:
            pass
        
        try:
            # Remove forwarding rules
            subprocess.run(f"sudo iptables -D FORWARD -i {self.tun_interface_name} -j ACCEPT 2>/dev/null || true", shell=True)
            subprocess.run(f"sudo iptables -D FORWARD -o {self.tun_interface_name} -j ACCEPT 2>/dev/null || true", shell=True)
        except:
            pass
        
        try:
            # Delete TUN interface
            subprocess.run(f"sudo ip link delete {self.tun_interface_name} 2>/dev/null || true", shell=True)
            print(f"✓ TUN interface cleaned up")
        except:
            pass
    
    def start(self):
        """Start the VPN server."""
        print("=" * 60)
        print("VPN SERVER STARTING")
        print(f"Platform: {platform.system()}")
        print("=" * 60)
        
        # Get and display server IP
        try:
            result = subprocess.run(
                "ip route | grep default | awk '{print $5}'", 
                shell=True, 
                capture_output=True, 
                text=True
            )
            iface = result.stdout.strip()
            if iface:
                result = subprocess.run(
                    f"ip addr show {iface} | grep 'inet ' | awk '{{print $2}}' | cut -d/ -f1",
                    shell=True,
                    capture_output=True,
                    text=True
                )
                server_ip = result.stdout.strip()
                print(f"\n[INFO] Server IP (for clients): {server_ip}")
                print(f"  Clients should connect to: {server_ip}:{self.port}")
        except:
            print("\n[INFO] Could not auto-detect IP")
        
        # ============================================================
        # STEP 1: Setup TUN Interface with all configurations
        # ============================================================
        if not self._setup_tun_interface():
            print("✗ TUN setup failed. Continuing anyway...")
        
        # ============================================================
        # STEP 2: Start TCP Server
        # ============================================================
        print("\n[2/5] Starting TCP server...")
        try:
            self.server_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM)
            self.server_socket.setsockopt(socket.SOL_SOCKET, socket.SO_REUSEADDR, 1)
            self.server_socket.bind((self.host, self.port))
            self.server_socket.listen(50)
            print(f"✓ Server listening on {self.host}:{self.port}")
        except Exception as e:
            print(f"✗ Failed to start server: {e}")
            return
        
        # ============================================================
        # STEP 3: Start TUN Reader Thread
        # ============================================================
        print("\n[3/5] Starting TUN reader...")
        if self.tun_fd:
            tun_thread = threading.Thread(target=self._tun_reader_loop, daemon=True)
            tun_thread.start()
            print("✓ TUN reader started")
        else:
            print("⚠ TUN reader disabled (no TUN interface)")
        
        # ============================================================
        # STEP 4: Start Stats Logger
        # ============================================================
        print("\n[4/5] Starting stats logger...")
        stats_thread = threading.Thread(target=self._stats_logger_loop, daemon=True)
        stats_thread.start()
        print("✓ Stats logger started")
        
        # ============================================================
        # STEP 5: Ready
        # ============================================================
        print("\n[5/5] Server ready!")
        print("=" * 60)
        print("SERVER READY!")
        print(f"  - TUN: {self.tun_interface_name} ({self.tun_ip})")
        print(f"  - TCP: {self.host}:{self.port}")
        print("=" * 60)
        print("\nPress Ctrl+C to stop\n")
        
        # ============================================================
        # Main Accept Loop
        # ============================================================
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
                    # Receive packet length
                    length_bytes = client_socket.recv(4)
                    if not length_bytes:
                        print(f"[-] {username} disconnected (no data)")
                        break
                    
                    data_len = struct.unpack('!I', length_bytes)[0]
                    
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
                        self._handle_control_packet(decrypted_data, client_socket, username)
                        
                    elif packet_type == PACKET_AUTH:
                        print(f"  Auth packet from {username}")
                        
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
            print(f"  → Forwarding packet to {ip_info['dst_ip']}")
            
            # Send response back to client (echo for testing)
            encrypted = encrypt_packet(PACKET_DATA, packet)
            try:
                length = len(encrypted)
                client_socket.send(struct.pack('!I', length))
                client_socket.send(encrypted)
                print(f"  ✓ Echoed packet back to client")
            except Exception as e:
                print(f"Error sending response: {e}")
                
        except Exception as e:
            print(f"Forward error: {e}")
    
    def _handle_control_packet(self, data, client_socket, username):
        """Handle control packets from client."""
        print(f"  Control packet from {username}: {data[:50]}...")
        
        try:
            if data == b'ping':
                print(f"  ✓ Received ping, sending pong")
                encrypted = encrypt_packet(PACKET_CONTROL, b'pong')
                length = len(encrypted)
                client_socket.send(struct.pack('!I', length))
                client_socket.send(encrypted)
                
            elif data.startswith(b'MOCK_PING'):
                try:
                    count = data.decode().split('_')[-1]
                    response = f"MOCK_PONG_{count}".encode()
                    print(f"  ✓ Received mock ping #{count}, sending mock pong")
                    
                    encrypted = encrypt_packet(PACKET_CONTROL, response)
                    length = len(encrypted)
                    client_socket.send(struct.pack('!I', length))
                    client_socket.send(encrypted)
                    print(f"  ✓ Sent mock pong #{count}")
                except Exception as e:
                    print(f"  ✗ Error processing mock ping: {e}")
                    
            else:
                print(f"  Unknown control packet: {data[:50]}")
                
        except Exception as e:
            print(f"  ✗ Error handling control packet: {e}")
    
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
        
        # Clean up TUN interface and rules
        self._cleanup_tun_interface()
        
        print("[*] Server stopped")

def main():
    """Main entry point."""
    def signal_handler(sig, frame):
        print("\n\nReceived Ctrl+C, shutting down...")
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    
    # Check for root privileges
    if os.geteuid() != 0:
        print("=" * 60)
        print("⚠ WARNING: You are not running as root!")
        print("  TUN creation and routing require root privileges.")
        print("  Please run: sudo python3 server.py")
        print("=" * 60)
        print("\nTrying to continue anyway (may fail)...")
    
    # Print network info
    print("=" * 60)
    print("NETWORK INFORMATION")
    print("=" * 60)
    print("Your Ubuntu VM IP addresses:")
    try:
        result = subprocess.run("ip addr show | grep 'inet ' | grep -v 127.0.0.1", shell=True, capture_output=True, text=True)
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