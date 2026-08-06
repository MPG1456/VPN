#!/usr/bin/env python3
# config.py - Central configuration file

import os
import platform
import socket

class Config:
    # ============ Network Configuration ============
    def get_local_ip():
        try:
            s = socket.socket(socket.AF_INET, socket.SOCK_DGRAM)
            s.connect(("8.8.8.8", 80))
            ip = s.getsockname()[0]
            s.close()
            return ip
        except:
            return "127.0.0.1"
    
    SERVER_HOST = get_local_ip()
    SERVER_PORT = 8080
    
    WEB_HOST = '0.0.0.0'
    WEB_PORT = 5000
    
    # ============ TUN Interface Configuration ============
    TUN_INTERFACE_NAME = 'tun0' if platform.system() != 'Windows' else 'tun0'
    TUN_CLIENT_IP = '10.0.0.2'
    TUN_SERVER_IP = '10.0.0.1'
    TUN_NETWORK = '10.0.0.0/24'
    
    # ============ Encryption Configuration ============
    # MUST BE EXACTLY 32 BYTES FOR AES-256
    # Using a simple 32-byte key
    ENCRYPTION_KEY = b'01234567890123456789012345678901'  # Exactly 32 bytes
    
    # Alternative: Use a fixed key that's guaranteed to be 32 bytes
    @staticmethod
    def get_encryption_key():
        """Get the encryption key, ensuring it's exactly 32 bytes."""
        return Config.ENCRYPTION_KEY
    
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