#!/usr/bin/env python3
# config.py - Central configuration file

import os
import platform
import socket

class Config:
    # ============ Network Configuration ============
    # Get the VM's IP address automatically
    def get_local_ip():
        try:
            # Get the IP address of the default interface
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"
    
    # Server host - use the VM's IP address
    # For Ubuntu VM, this will be something like 192.168.x.x
    SERVER_HOST = get_local_ip()  # Auto-detect VM IP
    SERVER_PORT = 8080
    
    WEB_HOST = '0.0.0.0'
    WEB_PORT = 5000
    
    # ============ TUN Interface Configuration ============
    TUN_INTERFACE_NAME = 'tun0' if platform.system() != 'Windows' else 'tun0'
    TUN_CLIENT_IP = '10.0.0.2'
    TUN_SERVER_IP = '10.0.0.1'
    TUN_NETWORK = '10.0.0.0/24'
    
    # ============ Encryption Configuration ============
    ENCRYPTION_KEY = b'ThisIsA32ByteKeyForAES256Encryption!'
    
    # ============ Database Configuration ============
    DATABASE_PATH = 'vpn.db'
    
    # ============ Rate Limiting Configuration ============
    DEFAULT_BANDWIDTH_LIMIT = 1024 * 1024
    DEFAULT_QUOTA_LIMIT = 2 * 1024 * 1024 * 1024
    
    # ============ Session Configuration ============
    SESSION_TIMEOUT_NORMAL = 24 * 60 * 60
    SESSION_TIMEOUT_REMEMBER = 30 * 24 * 60 * 60
    
    # ============ Logging Configuration ============
    LOG_LEVEL = 'INFO'
    LOG_FILE = 'vpn.log'
    
    # ============ Platform Settings ============
    IS_WINDOWS = platform.system() == 'Windows'
    IS_LINUX = platform.system() == 'Linux'
    IS_MAC = platform.system() == 'Darwin'

# Create a server_config.py for Windows clients to use
def create_client_config(server_ip):
    """Create a config file for Windows client with specific server IP."""
    config_content = f"""
# Client config generated for server at {server_ip}
SERVER_HOST = '{server_ip}'
SERVER_PORT = 8080
# ... other config ...
"""
    with open('client_config.py', 'w') as f:
        f.write(config_content)