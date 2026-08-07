import socket
import threading
import time
import struct
import signal
import sys
import platform
import subprocess
import os
import select
from server_config import Config
from encryption import encrypt_packet, decrypt_packet, PACKET_DATA, PACKET_AUTH, PACKET_CONTROL
from tun import create_tun_interface, configure_tun_interface, read_tun_packet, write_tun_packet
from nat import NATTable, PacketParser
from database import Database
from auth import AuthHandler
from ratelimit import GlobalRateLimiter
from traffic import TrafficAnalyzer

class VPNServer:
    def __init__(self, host=None, port=None):
        self.host = host or '0.0.0.0'
        self.port = port or Config.SERVER_PORT
        
        self.db = Database()
        self.auth_handler = AuthHandler(self.db)
        self.nat_table = NATTable()
        self.rate_limiter = GlobalRateLimiter()
        self.traffic_analyzer = TrafficAnalyzer(self.db)
        
        self.clients = {}
        self.client_lock = threading.Lock()
        
        self.tun_fd = None
        self.tun_interface_name = Config.TUN_INTERFACE_NAME
        self.tun_ip = Config.TUN_SERVER_IP
        self.tun_network = Config.TUN_NETWORK
        
        self.server_socket = None
        self.running = True
        
        self.stats = {
            'total_connections': 0,
            'active_connections': 0,
            'total_bytes': 0,
            'start_time': time.time()
        }
        self.stats_lock = threading.Lock()
    
    def _setup_tun_interface(self):
        try:
            self.tun_fd = create_tun_interface(self.tun_interface_name)
            print(f"✓ Created TUN interface: {self.tun_interface_name}")
        except Exception as e:
            print(f"✗ Failed to create TUN: {e}")
            return False
        
        try:
            cmd = f"sudo ip addr add {self.tun_ip}/24 dev {self.tun_interface_name} 2>/dev/null || true"
            subprocess.run(cmd, shell=True, check=True)
            print(f"✓ Assigned IP {self.tun_ip}")
        except Exception as e:
            print(f"⚠ IP assignment: {e}")
        
        try:
            subprocess.run(f"sudo ip link set {self.tun_interface_name} up", shell=True, check=True)
            print(f"✓ TUN interface is UP")
        except Exception as e:
            print(f"✗ Failed to bring UP: {e}")
            return False
        
        try:
            subprocess.run(f"sudo ip route add {self.tun_network} dev {self.tun_interface_name} 2>/dev/null || true", shell=True)
            print(f"✓ Route added for {self.tun_network}")
        except Exception as e:
            print(f"⚠ Route: {e}")
        
        try:
            subprocess.run("sudo sysctl -w net.ipv4.ip_forward=1", shell=True, check=True)
            print(f"✓ IP forwarding enabled")
        except Exception as e:
            print(f"⚠ IP forwarding: {e}")
        
        try:
            default_iface = subprocess.run(
                "ip route | grep default | awk '{print $5}'",
                shell=True, capture_output=True, text=True
            ).stdout.strip()
            
            if default_iface:
                subprocess.run(
                    f"sudo iptables -t nat -A POSTROUTING -s {self.tun_network} -o {default_iface} -j MASQUERADE 2>/dev/null || true",
                    shell=True
                )
                print(f"✓ NAT (MASQUERADE) on {default_iface}")
        except Exception as e:
            print(f"⚠ NAT: {e}")
        
        try:
            subprocess.run(f"sudo iptables -A FORWARD -i {self.tun_interface_name} -j ACCEPT 2>/dev/null || true", shell=True)
            subprocess.run(f"sudo iptables -A FORWARD -o {self.tun_interface_name} -j ACCEPT 2>/dev/null || true", shell=True)
            print(f"✓ Forwarding allowed")
        except Exception as e:
            print(f"⚠ Forwarding: {e}")
        
        print(f"✓ TUN setup complete!")
        return True
    
    def start(self):
        print("=" * 60)
        print("VPN SERVER STARTING")
        print(f"Platform: {platform.system()}")
        print("=" * 60)
        
        print("\n[INFO] Server IPs:")
        result = subprocess.run("ip addr show | grep 'inet ' | grep -v 127.0.0.1", shell=True, capture_output=True, text=True)
        print(result.stdout)
        
        if not self._setup_tun_interface():
            print("⚠ TUN setup had issues, continuing...")
        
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
        
        print("\n[3/5] Starting TUN reader...")
        if self.tun_fd:
            tun_thread = threading.Thread(target=self._tun_reader_loop, daemon=True)
            tun_thread.start()
            print("✓ TUN reader started")
        
        print("\n[4/5] Starting stats logger...")
        stats_thread = threading.Thread(target=self._stats_logger_loop, daemon=True)
        stats_thread.start()
        print("✓ Stats logger started")
        
        print("\n[5/5] Server ready!")
        print("=" * 60)
        print(f"  - TUN: {self.tun_interface_name} ({self.tun_ip})")
        print(f"  - TCP: {self.host}:{self.port}")
        print("=" * 60)
        print("\nPress Ctrl+C to stop\n")
        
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
        try:
            user = self.auth_handler.handle_client_auth(client_socket, client_addr)
            if not user:
                client_socket.close()
                return
            
            username = user['username']
            user_id = user['id']
            print(f"[+] {username} authenticated successfully")
            
            limiter = self.rate_limiter.get_limiter(user_id)
            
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
            
            while self.running:
                try:
                    length_bytes = client_socket.recv(4)
                    if not length_bytes:
                        print(f"[-] {username} disconnected")
                        break
                    
                    data_len = struct.unpack('!I', length_bytes)[0]
                    
                    if data_len > 65535 or data_len < 1:
                        break
                    
                    encrypted_data = b''
                    while len(encrypted_data) < data_len:
                        chunk = client_socket.recv(data_len - len(encrypted_data))
                        if not chunk:
                            break
                        encrypted_data += chunk
                    
                    if len(encrypted_data) < data_len:
                        break
                    
                    try:
                        packet_type, decrypted_data = decrypt_packet(encrypted_data)
                    except Exception as e:
                        print(f"[!] Decryption failed: {e}")
                        break
                    
                    if packet_type == PACKET_DATA:
                        allowed, remaining, rate = limiter.allow(len(decrypted_data))
                        if not allowed:
                            print(f"[!] {username} rate limited")
                            break
                        
                        with self.stats_lock:
                            self.stats['total_bytes'] += len(decrypted_data)
                        client_info['bytes_sent'] += len(decrypted_data)
                        
                        self._forward_packet(decrypted_data, client_socket, user_id)
                        
                    elif packet_type == PACKET_CONTROL:
                        self._handle_control_packet(decrypted_data, client_socket, username)
                        
                except socket.timeout:
                    continue
                except socket.error as e:
                    print(f"[!] Socket error: {e}")
                    break
                except Exception as e:
                    print(f"[!] Error: {e}")
                    break
            
        except Exception as e:
            print(f"[!] Error handling client: {e}")
        finally:
            self._cleanup_client(client_socket)
    
    def _forward_packet(self, packet, client_socket, user_id):
        try:
            import socket
            ip_info = PacketParser.parse_ip_header(packet)
            if not ip_info:
                return
            
            print(f"  → Packet: {ip_info['src_ip']} -> {ip_info['dst_ip']} (proto: {ip_info['protocol']})")
            
            if ip_info['dst_ip'] == '10.0.0.1':
                if ip_info['protocol'] == 1:
                    print("  → ICMP ping to server, sending reply")
                    packet_list = bytearray(packet)
                    
                    src_ip = socket.inet_aton('10.0.0.1')
                    dst_ip = socket.inet_aton('10.0.0.2')
                    packet_list[12:16] = src_ip
                    packet_list[16:20] = dst_ip
                    
                    icmp_offset = ip_info['ihl']
                    if packet_list[icmp_offset] == 8:
                        packet_list[icmp_offset] = 0
                        packet_list[icmp_offset+2:icmp_offset+4] = b'\x00\x00'
                    
                    reply_packet = bytes(packet_list)
                    
                    encrypted = encrypt_packet(PACKET_DATA, reply_packet)
                    length = len(encrypted)
                    client_socket.send(struct.pack('!I', length))
                    client_socket.send(encrypted)
                    print(f"  ✓ Sent ICMP reply")
                    return
            
            transport_info = PacketParser.parse_tcp_udp_header(packet, ip_info['ihl'])
            
            if ip_info['protocol'] == 1:
                print("  → ICMP packet, forwarding")
                
                assigned_port = self.nat_table.add_entry(
                    client_ip=ip_info['src_ip'],
                    client_port=0,
                    dest_ip=ip_info['dst_ip'],
                    dest_port=0,
                    client_socket=client_socket,
                    client_id=user_id
                )
                
                modified_packet = PacketParser.modify_ip_addresses(
                    packet,
                    new_src_ip=Config.TUN_SERVER_IP
                )
                
                dest_ip = ip_info['dst_ip']
                
                try:
                    forward_socket = socket.socket(socket.AF_INET, socket.SOCK_RAW, socket.IPPROTO_ICMP)
                    forward_socket.sendto(modified_packet, (dest_ip, 0))
                    forward_socket.close()
                    print(f"  ✓ ICMP sent to {dest_ip}")
                except Exception as e:
                    print(f"  ✗ ICMP error: {e}")
                return
            
            if transport_info and 'src_port' in transport_info:
                src_port = transport_info.get('src_port')
                dst_port = transport_info.get('dst_port')
                
                if src_port and dst_port:
                    assigned_port = self.nat_table.add_entry(
                        client_ip=ip_info['src_ip'],
                        client_port=src_port,
                        dest_ip=ip_info['dst_ip'],
                        dest_port=dst_port,
                        client_socket=client_socket,
                        client_id=user_id
                    )
                    
                    dest_ip = ip_info['dst_ip']
                    dest_port = dst_port
                    
                    print(f"  → Forwarding TCP/UDP to {dest_ip}:{dest_port}")
                    
                    try:
                        forward_socket = socket.socket(socket.AF_INET, socket.SOCK_STREAM if ip_info['protocol'] == 6 else socket.SOCK_DGRAM)
                        forward_socket.settimeout(15.0)
                        
                        if ip_info['protocol'] == 6:
                            forward_socket.connect((dest_ip, dest_port))
                            print(f"  ✓ Connected to {dest_ip}:{dest_port}")
                            
                            forward_socket.send(packet[ip_info['ihl']:])
                            print(f"  ✓ TCP data sent ({len(packet[ip_info['ihl']:])} bytes)")
                            
                            response = forward_socket.recv(65535)
                            if response:
                                print(f"  ← Received {len(response)} bytes response")
                                self._send_tcp_response(response, ip_info, transport_info, client_socket, user_id)
                            else:
                                print(f"  ⚠ Empty response")
                                
                        else:
                            forward_socket.sendto(packet[ip_info['ihl']:], (dest_ip, dest_port))
                            print(f"  ✓ UDP data sent")
                            
                    except ConnectionRefusedError:
                        print(f"  ✗ Connection refused by {dest_ip}:{dest_port}")
                    except socket.timeout:
                        print(f"  ⚠ Socket timeout")
                    except Exception as e:
                        print(f"  ✗ Forward error: {e}")
                    finally:
                        forward_socket.close()
                return
                    
        except Exception as e:
            print(f"Forward error: {e}")
    
    def _send_tcp_response(self, response_data, ip_info, transport_info, client_socket, user_id):
        try:
            import socket
            
            src_port = transport_info.get('dst_port')
            dst_port = transport_info.get('src_port')
            src_ip = ip_info['dst_ip']
            dst_ip = ip_info['src_ip']
            
            print(f"  → Building response packet: {src_ip}:{src_port} -> {dst_ip}:{dst_port}")
            
            ip_header = bytearray()
            ip_header += struct.pack('!BB', 0x45, 0x00)
            ip_header += struct.pack('!H', 20 + 20 + len(response_data))
            ip_header += struct.pack('!HH', 0x1234, 0x0000)
            ip_header += struct.pack('!BB', 0x40, 6)
            ip_header += struct.pack('!H', 0x0000)
            ip_header += socket.inet_aton(src_ip)
            ip_header += socket.inet_aton(dst_ip)
            
            tcp_header = bytearray()
            tcp_header += struct.pack('!H', src_port)
            tcp_header += struct.pack('!H', dst_port)
            tcp_header += struct.pack('!I', 0x00000001)
            tcp_header += struct.pack('!I', 0x00000001)
            tcp_header += struct.pack('!BB', 0x50, 0x18)
            tcp_header += struct.pack('!H', 0xFFFF)
            tcp_header += struct.pack('!H', 0x0000)
            
            packet = ip_header + tcp_header + response_data
            
            encrypted = encrypt_packet(PACKET_DATA, bytes(packet))
            length = len(encrypted)
            client_socket.send(struct.pack('!I', length))
            client_socket.send(encrypted)
            print(f"  ✓ Response forwarded to client ({len(response_data)} bytes)")
            
        except Exception as e:
            print(f"  ✗ Response error: {e}")
    
    def _handle_icmp_reply(self, packet):
        try:
            import socket
            ip_info = PacketParser.parse_ip_header(packet)
            if not ip_info:
                return
            
            src_ip = ip_info['src_ip']
            dst_ip = ip_info['dst_ip']
            
            result = self.nat_table.lookup(
                src_ip=src_ip,
                src_port=0,
                dest_ip=dst_ip,
                dest_port=0
            )
            
            if result:
                client_ip, client_port, client_socket, client_id = result
                print(f"  → Found NAT entry: client {client_ip}")
                
                modified_packet = PacketParser.modify_ip_addresses(
                    packet,
                    new_dst_ip=client_ip
                )
                
                encrypted = encrypt_packet(PACKET_DATA, modified_packet)
                length = len(encrypted)
                client_socket.send(struct.pack('!I', length))
                client_socket.send(encrypted)
                print(f"  ✓ ICMP reply forwarded")
            else:
                print(f"  ⚠ No NAT entry found for ICMP")
            
        except Exception as e:
            print(f"ICMP reply error: {e}")
    
    def _tun_reader_loop(self):
        print("[*] TUN reader thread started")
        
        while self.running and self.tun_fd:
            try:
                packet = read_tun_packet(self.tun_fd)
                if not packet:
                    time.sleep(0.01)
                    continue
                
                ip_info = PacketParser.parse_ip_header(packet)
                if not ip_info:
                    continue
                
                print(f"  ← TUN packet: {ip_info['src_ip']} -> {ip_info['dst_ip']} (proto: {ip_info['protocol']})")
                
                if ip_info['protocol'] == 1:
                    self._handle_icmp_reply(packet)
                
            except Exception as e:
                if self.running:
                    print(f"TUN reader error: {e}")
                time.sleep(0.1)
    
    def _handle_control_packet(self, data, client_socket, username):
        if data == b'ping':
            encrypted = encrypt_packet(PACKET_CONTROL, b'pong')
            client_socket.send(struct.pack('!I', len(encrypted)))
            client_socket.send(encrypted)
        elif data.startswith(b'MOCK_PING'):
            try:
                count = data.decode().split('_')[-1]
                response = f"MOCK_PONG_{count}".encode()
                encrypted = encrypt_packet(PACKET_CONTROL, response)
                client_socket.send(struct.pack('!I', len(encrypted)))
                client_socket.send(encrypted)
            except:
                pass
    
    def _cleanup_client(self, client_socket):
        with self.client_lock:
            if client_socket in self.clients:
                del self.clients[client_socket]
                self.stats['active_connections'] = len(self.clients)
                try:
                    client_socket.close()
                except:
                    pass
    
    def _stats_logger_loop(self):
        while self.running:
            time.sleep(30)
            with self.stats_lock:
                print(f"\n[STATS] Active: {self.stats['active_connections']}, "
                      f"Total: {self.stats['total_connections']}, "
                      f"Traffic: {self.stats['total_bytes']/1024/1024:.2f} MB")
    
    def stop(self):
        print("\n[*] Shutting down...")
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
    def signal_handler(sig, frame):
        print("\n\nShutting down...")
        sys.exit(0)
    
    signal.signal(signal.SIGINT, signal_handler)
    
    print("=" * 60)
    print("Starting VPN Server")
    print("=" * 60)
    print("Server IPs:")
    import subprocess
    subprocess.run("ip addr show | grep 'inet ' | grep -v 127.0.0.1", shell=True)
    print("=" * 60)
    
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