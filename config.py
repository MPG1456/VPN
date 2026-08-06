import os

class Config:
    SERVER_HOST = '0.0.0.0'
    SERVER_PORT = 8080
    WEB_HOST = '0.0.0.0'
    WEB_PORT = 5000
    
    TUN_INTERFACE_NAME = 'tun0'
    TUN_CLIENT_IP = '10.0.0.2'
    TUN_SERVER_IP = '10.0.0.1'
    TUN_NETWORK = '10.0.0.0/24'
    
    ENCRYPTION_KEY = b'ThisIsA32ByteKeyForAES256Encryption!'
    
    DATABASE_PATH = 'vpn.db'
    
    DEFAULT_BANDWIDTH_LIMIT = 1024 * 1024
    DEFAULT_QUOTA_LIMIT = 2 * 1024 * 1024 * 1024
    
    SESSION_TIMEOUT_NORMAL = 24 * 60 * 60
    SESSION_TIMEOUT_REMEMBER = 30 * 24 * 60 * 60
    
    LOG_LEVEL = 'INFO'
    LOG_FILE = 'vpn.log'