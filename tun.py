#!/usr/bin/env python3
# tun.py - TUN interface creation and management

import os
import fcntl
import struct
import subprocess
import socket
import time
from config import Config

# ioctl constants for TUN device
# These are Linux kernel constants
TUNSETIFF = 0x400454ca      # Command to set up TUN interface
IFF_TUN = 0x0001            # Flag: TUN interface (not TAP)
IFF_NO_PI = 0x1000          # Flag: Don't include packet info header

def create_tun_interface(interface_name=None):
    """
    Create a TUN virtual network interface.
    
    Args:
        interface_name: Name for interface (e.g., 'tun0')
    
    Returns:
        int: File descriptor for TUN interface
    
    The TUN device works like this:
    1. The OS has a special device at /dev/net/tun
    2. Opening this device creates a virtual network interface
    3. Writing to this file injects packets into the OS network stack
    4. Reading from this file gets packets the OS wants to send
    
    This is how VPNs work - they capture system traffic through
    the virtual interface and forward it through the tunnel.
    """
    if interface_name is None:
        interface_name = Config.TUN_INTERFACE_NAME
    
    try:
        # Open the TUN device file
        # O_RDWR = read/write access
        # /dev/net/tun is the Linux TUN/TAP driver
        tun_fd = os.open("/dev/net/tun", os.O_RDWR)
        
        # Prepare the ioctl structure
        # Format: Interface name (16 bytes) + Flags (2 bytes)
        # struct.pack with '16sH' means: 16-byte string, unsigned short
        # IFF_TUN: Create TUN interface (Layer 3)
        # IFF_NO_PI: Don't include packet info header (just raw IP packets)
        iface = struct.pack("16sH", interface_name.encode(), IFF_TUN | IFF_NO_PI)
        
        # Execute ioctl to create the interface
        # fcntl.ioctl performs device-specific operations
        # TUNSETIFF tells the kernel to create the interface
        fcntl.ioctl(tun_fd, TUNSETIFF, iface)
        
        print(f"✓ Created TUN interface: {interface_name}")
        return tun_fd
        
    except OSError as e:
        print(f"✗ Failed to create TUN interface: {e}")
        print("  Make sure you have permission to access /dev/net/tun")
        print("  Run: sudo chmod 666 /dev/net/tun")
        raise

def configure_tun_interface(interface_name=None, ip_address=None):
    """
    Configure the TUN interface with IP address and bring it up.
    
    This uses system commands to:
    1. Assign an IP address to the interface
    2. Bring the interface up (activate it)
    3. Add routing so traffic goes through the VPN
    
    Args:
        interface_name: Name of TUN interface
        ip_address: IP to assign (client side)
    """
    if interface_name is None:
        interface_name = Config.TUN_INTERFACE_NAME
    
    if ip_address is None:
        ip_address = Config.TUN_CLIENT_IP
    
    # Assign IP address to TUN interface
    # 'ip addr add' adds an IP address
    # 'dev tun0' specifies the interface
    cmd1 = f"sudo ip addr add {ip_address}/24 dev {interface_name}"
    
    # Bring the interface up (activate it)
    # 'ip link set tun0 up' enables the interface
    cmd2 = f"sudo ip link set {interface_name} up"
    
    # Add routing so all traffic goes through the VPN
    # 'ip route add default via 10.0.0.1' sends all traffic to VPN gateway
    cmd3 = f"sudo ip route add default via {Config.TUN_SERVER_IP} dev {interface_name} || true"
    
    # Execute all commands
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
    """
    Read one IP packet from the TUN interface.
    
    The OS writes packets destined for the TUN interface to the file.
    This function reads them one at a time.
    
    Args:
        tun_fd: File descriptor from create_tun_interface()
    
    Returns:
        bytes: Raw IP packet data
    
    Maximum IP packet size is 65535 bytes (2^16 - 1)
    """
    try:
        # Read up to 65535 bytes (maximum IP packet size)
        packet = os.read(tun_fd, 65535)
        return packet
    except OSError as e:
        print(f"Error reading from TUN: {e}")
        return None

def write_tun_packet(tun_fd, packet):
    """
    Write an IP packet to the TUN interface.
    
    This injects a packet into the OS network stack.
    The OS will treat it as if it came from a real network card.
    
    Args:
        tun_fd: File descriptor from create_tun_interface()
        packet: Raw IP packet data to write
    """
    try:
        os.write(tun_fd, packet)
        return True
    except OSError as e:
        print(f"Error writing to TUN: {e}")
        return False

def get_tun_interface_status(interface_name=None):
    """
    Check if TUN interface exists and is up.
    """
    if interface_name is None:
        interface_name = Config.TUN_INTERFACE_NAME
    
    try:
        # Use 'ip link show' to check interface status
        result = subprocess.run(
            f"ip link show {interface_name}",
            shell=True,
            capture_output=True,
            text=True
        )
        if result.returncode == 0:
            # Check if 'UP' is in the output
            if 'UP' in result.stdout:
                return True, "Interface is up"
            else:
                return True, "Interface exists but is down"
        else:
            return False, "Interface does not exist"
    except Exception as e:
        return False, f"Error checking status: {e}"

def delete_tun_interface(interface_name=None):
    """
    Delete TUN interface (clean up).
    """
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