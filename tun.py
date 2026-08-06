#!/usr/bin/env python3
# tun.py - TUN interface creation and management (Cross-Platform)

import os
import sys
import platform
import subprocess
import struct
import time

# Check platform
IS_WINDOWS = platform.system() == 'Windows'
IS_LINUX = platform.system() == 'Linux'
IS_MAC = platform.system() == 'Darwin'

def create_tun_interface(interface_name=None):
    """
    Create a TUN virtual network interface.
    Works on Linux and Windows (using TAP-Windows)
    """
    if IS_LINUX:
        return create_tun_linux(interface_name)
    elif IS_WINDOWS:
        return create_tun_windows(interface_name)
    else:
        raise NotImplementedError(f"Platform {platform.system()} not supported")

def create_tun_linux(interface_name=None):
    """Create TUN on Linux."""
    if interface_name is None:
        interface_name = 'tun0'
    
    try:
        # Open TUN device
        tun_fd = os.open("/dev/net/tun", os.O_RDWR)
        
        # TUNSETIFF ioctl
        TUNSETIFF = 0x400454ca
        IFF_TUN = 0x0001
        IFF_NO_PI = 0x1000
        
        iface = struct.pack("16sH", interface_name.encode(), IFF_TUN | IFF_NO_PI)
        import fcntl
        fcntl.ioctl(tun_fd, TUNSETIFF, iface)
        
        print(f"✓ Created TUN interface: {interface_name}")
        return tun_fd
    except OSError as e:
        print(f"✗ Failed to create TUN interface: {e}")
        print("  Make sure you have permission: sudo chmod 666 /dev/net/tun")
        raise

def create_tun_windows(interface_name=None):
    """
    Create TUN on Windows using TAP-Windows.
    Requires TAP-Windows driver installed (comes with OpenVPN)
    """
    if interface_name is None:
        interface_name = 'tun0'
    
    try:
        # On Windows, we use the TAP-Windows adapter
        # Try to find the TAP adapter
        result = subprocess.run(
            'wmic nic where "NetEnabled=true" get Name, Index',
            shell=True,
            capture_output=True,
            text=True
        )
        
        # Look for TAP adapter
        tap_adapters = []
        for line in result.stdout.split('\n'):
            if 'TAP' in line or 'tun' in line.lower():
                tap_adapters.append(line)
        
        if tap_adapters:
            print(f"✓ Found TAP adapter: {tap_adapters[0]}")
            # On Windows, we use the TAP adapter name
            # The file descriptor approach doesn't work on Windows
            # We'll use the adapter name for routing
            return tap_adapters[0].strip()
        else:
            print("✗ No TAP adapter found on Windows")
            print("  Please install TAP-Windows driver (from OpenVPN)")
            print("  Download: https://openvpn.net/community-downloads/")
            raise Exception("TAP-Windows driver not found")
            
    except Exception as e:
        print(f"✗ Failed to setup TUN on Windows: {e}")
        raise

def configure_tun_interface(interface_name=None, ip_address=None, server_mode=False):
    """
    Configure the TUN interface with IP address and bring it up.
    Cross-platform support.
    """
    if IS_LINUX:
        configure_tun_linux(interface_name, ip_address, server_mode)
    elif IS_WINDOWS:
        configure_tun_windows(interface_name, ip_address, server_mode)

def configure_tun_linux(interface_name=None, ip_address=None, server_mode=False):
    """Configure TUN on Linux."""
    if interface_name is None:
        interface_name = 'tun0'
    
    if ip_address is None:
        ip_address = '10.0.0.2' if not server_mode else '10.0.0.1'
    
    # Assign IP
    cmd1 = f"sudo ip addr add {ip_address}/24 dev {interface_name}"
    
    # Bring up
    cmd2 = f"sudo ip link set {interface_name} up"
    
    try:
        subprocess.run(cmd1, shell=True, check=True, capture_output=True)
        print(f"✓ Assigned IP {ip_address} to {interface_name}")
    except subprocess.CalledProcessError as e:
        if "File exists" not in str(e.stderr):
            print(f"  Warning: {e.stderr.decode()}")
    
    try:
        subprocess.run(cmd2, shell=True, check=True)
        print(f"✓ Interface {interface_name} is up")
    except subprocess.CalledProcessError as e:
        print(f"✗ Failed to bring up interface: {e}")
    
    # Routing
    if not server_mode:
        try:
            cmd3 = f"sudo ip route add {ip_address}/24 dev {interface_name} || true"
            subprocess.run(cmd3, shell=True, check=True)
            print(f"✓ Route added for {ip_address}/24 via {interface_name}")
        except:
            pass

def configure_tun_windows(interface_name=None, ip_address=None, server_mode=False):
    """
    Configure TUN on Windows using netsh and route commands.
    """
    if interface_name is None:
        interface_name = 'tun0'
    
    if ip_address is None:
        ip_address = '10.0.0.2' if not server_mode else '10.0.0.1'
    
    try:
        # Find the TAP adapter index
        result = subprocess.run(
            'wmic nic where "NetEnabled=true" get Name, Index',
            shell=True,
            capture_output=True,
            text=True
        )
        
        # Parse the output to find TAP adapter index
        tap_index = None
        for line in result.stdout.split('\n'):
            if 'TAP' in line or 'tun' in line.lower():
                parts = line.split()
                if parts and parts[-1].isdigit():
                    tap_index = parts[-1]
                    break
        
        if tap_index:
            # Configure IP using netsh
            cmd1 = f'netsh interface ip set address name="{interface_name}" static {ip_address} 255.255.255.0'
            subprocess.run(cmd1, shell=True)
            print(f"✓ Assigned IP {ip_address} to {interface_name}")
            
            # Add route
            cmd2 = f'route add {ip_address} mask 255.255.255.255 {ip_address}'
            subprocess.run(cmd2, shell=True)
            print(f"✓ Route added for {ip_address}")
        else:
            print("✗ Could not find TAP adapter for configuration")
            
    except Exception as e:
        print(f"✗ Failed to configure TUN on Windows: {e}")

def read_tun_packet(tun_fd):
    """Read one IP packet from the TUN interface."""
    try:
        if IS_WINDOWS:
            # On Windows, reading from TAP adapter is different
            # For now, we'll use a workaround with socket
            # This is a placeholder - real Windows TUN reading needs special handling
            import socket
            # Create a socket that reads from the TAP adapter
            # This is simplified - in practice you'd use a library like pywin32
            pass
        else:
            packet = os.read(tun_fd, 65535)
            return packet
    except OSError as e:
        print(f"Error reading from TUN: {e}")
        return None

def write_tun_packet(tun_fd, packet):
    """Write an IP packet to the TUN interface."""
    try:
        if IS_WINDOWS:
            # Windows TAP writing is different
            # For now, placeholder
            pass
        else:
            os.write(tun_fd, packet)
            return True
    except OSError as e:
        print(f"Error writing to TUN: {e}")
        return False

def delete_tun_interface(interface_name=None):
    """Delete TUN interface (clean up)."""
    if interface_name is None:
        interface_name = 'tun0'
    
    if IS_LINUX:
        try:
            subprocess.run(
                f"sudo ip link delete {interface_name}",
                shell=True,
                check=True
            )
            print(f"✓ Deleted TUN interface: {interface_name}")
        except subprocess.CalledProcessError:
            print(f"✗ Failed to delete {interface_name} (may not exist)")
    elif IS_WINDOWS:
        print("  On Windows, manually disable the TAP adapter in Network Settings")