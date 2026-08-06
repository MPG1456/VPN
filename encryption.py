from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import os
import struct

from config import Config

PACKET_DATA = 0x01
PACKET_AUTH = 0x02
PACKET_CONTROL = 0x03

def encrypt_packet(packet_type, data):
    key = Config.ENCRYPTION_KEY
    
    if len(key) != 32:
        raise ValueError(f"Key must be 32 bytes, got {len(key)}")
    
    iv = os.urandom(16)
    
    try:
        cipher = AES.new(key, AES.MODE_CBC, iv)
        
        # Pad data to multiple of AES block size (16 bytes)
        # PKCS7 padding adds bytes equal to the number of padding bytes
        padded_data = pad(data, AES.block_size)
        
        # Encrypt the padded data
        ciphertext = cipher.encrypt(padded_data)
        
        # Combine: packet_type (1 byte) + IV (16 bytes) + ciphertext
        result = bytes([packet_type]) + iv + ciphertext
        
        return result
        
    except Exception as e:
        raise RuntimeError(f"Encryption failed: {e}")

def decrypt_packet(encrypted_data):
    """
    Decrypt packet data with AES-256-CBC.
    
    Args:
        encrypted_data: bytes [packet_type][IV(16 bytes)][ciphertext]
    
    Returns:
        tuple: (packet_type, decrypted_data)
        
    The decryption process:
    1. Extract packet type from first byte
    2. Extract IV (next 16 bytes)
    3. Extract ciphertext (remaining bytes)
    4. Decrypt with AES-256-CBC
    5. Remove padding
    """
    # Get encryption key from config
    key = Config.ENCRYPTION_KEY
    
    # Ensure we have enough data
    if len(encrypted_data) < 17:  # 1 byte type + 16 bytes IV
        raise ValueError("Encrypted data too short")
    
    # Extract packet type (first byte)
    packet_type = encrypted_data[0]
    
    # Extract IV (next 16 bytes)
    iv = encrypted_data[1:17]
    
    # Extract ciphertext (remaining bytes)
    ciphertext = encrypted_data[17:]
    
    try:
        # Create AES cipher in CBC mode with the extracted IV
        cipher = AES.new(key, AES.MODE_CBC, iv)
        
        # Decrypt the ciphertext
        padded_data = cipher.decrypt(ciphertext)
        
        # Remove PKCS7 padding
        plaintext = unpad(padded_data, AES.block_size)
        
        return packet_type, plaintext
        
    except Exception as e:
        raise RuntimeError(f"Decryption failed: {e}")

def generate_session_key():
    """
    Generate a random session key for key exchange.
    In a real implementation, this would be used for forward secrecy.
    """
    return os.urandom(32)

def encrypt_with_session_key(key, data):
    """
    Encrypt data with a session key (for key exchange).
    """
    if len(key) != 32:
        raise ValueError("Session key must be 32 bytes")
    
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_data = pad(data, AES.block_size)
    ciphertext = cipher.encrypt(padded_data)
    
    return iv + ciphertext

def decrypt_with_session_key(key, encrypted_data):
    """
    Decrypt data with a session key.
    """
    if len(key) != 32:
        raise ValueError("Session key must be 32 bytes")
    
    iv = encrypted_data[:16]
    ciphertext = encrypted_data[16:]
    
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_data = cipher.decrypt(ciphertext)
    plaintext = unpad(padded_data, AES.block_size)
    
    return plaintext