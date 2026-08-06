import os
import fcntl
import struct
import subprocess
import socket
import time
from server_config import Config

TUNSETIFF = 0x400454ca
IFF_TUN = 0x0001
IFF_NO_PI = 0x1000

def create_tun_interface(interface_name=None):
    if interface_name is None:
        interface_name = Config.TUN_INTERFACE_NAME
    
    try:
        tun_fd = os.open("/dev/net/tun", os.O_RDWR)
        
        iface = struct.pack("16sH", interface_name.encode(), IFF_TUN | IFF_NO_PI)
        
        fcntl.ioctl(tun_fd, TUNSETIFF, iface)
        
        print(f"✓ Created TUN interface: {interface_name}")
        return tun_fd
        
    except OSError as e:
        print(f"✗ Failed to create TUN interface: {e}")
        print("  Make sure you have permission to access /dev/net/tun")
        print("  Run: sudo chmod 666 /dev/net/tun")
        raise

def configure_tun_interface(interface_name=None, ip_address=None):
    if interface_name is None:
        interface_name = Config.TUN_INTERFACE_NAME
    
    if ip_address is None:
        ip_address = Config.TUN_CLIENT_IP
    
    cmd1 = f"sudo ip addr add {ip_address}/24 dev {interface_name}"
    
    cmd2 = f"sudo ip link set {interface_name} up"

    cmd3 = f"sudo ip route add default via {Config.TUN_SERVER_IP} dev {interface_name} || true"
    
    try:
        subprocess.run(cmd1, shell=True, check=True, capture_output=True)
        print(f"✓ Assigned IP {ip_address} to {interface_name}")
    except subprocess.CalledProcessError as e:
        print(f"  IP already assigned or error: {e.stderr.decode()}")
    
    try:
        subprocess.run(cmd2, shell=True, check=True)
        print(f"✓ Interface {interface_name} is up")
    except subprocess.CalledProcessError as e:
        print(f"✗ Failed to bring up interface: {e}")
    
    try:
        subprocess.run(cmd3, shell=True, check=True)
        print(f"✓ Routing set: all traffic via {interface_name}")
    except subprocess.CalledProcessError:
        print("  Routing may already be set")

def read_tun_packet(tun_fd):
    try:
        packet = os.read(tun_fd, 65535)
        return packet
    except OSError as e:
        print(f"Error reading from TUN: {e}")
        return None

def write_tun_packet(tun_fd, packet):
    try:
        os.write(tun_fd, packet)
        return True
    except OSError as e:
        print(f"Error writing to TUN: {e}")
        return False

def get_tun_interface_status(interface_name=None):
    if interface_name is None:
        interface_name = Config.TUN_INTERFACE_NAME
    
    try:
        result = subprocess.run(
            f"ip link show {interface_name}",
            shell=True,
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            if 'UP' in result.stdout:
                return True, "Interface is up"
            else:
                return True, "Interface exists but is down"
        else:
            return False, "Interface does not exist"
    except Exception as e:
        return False, f"Error checking status: {e}"

def delete_tun_interface(interface_name=None):
    if interface_name is None:
        interface_name = Config.TUN_INTERFACE_NAME
    
    try:
        subprocess.run(
            f"sudo ip link delete {interface_name}",
            shell=True,
            check=True
        )
        print(f"✓ Deleted TUN interface: {interface_name}")
        return True
    except subprocess.CalledProcessError:
        print(f"✗ Failed to delete {interface_name} (may not exist)")
        return False