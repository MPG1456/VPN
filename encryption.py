#!/usr/bin/env python3
# encryption.py - AES encryption/decryption functions

from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import os
import struct
import hashlib

# Import encryption key from config
from config import Config

# Define packet types
PACKET_DATA = 0x01
PACKET_AUTH = 0x02
PACKET_CONTROL = 0x03

def get_encryption_key():
    """
    Get a properly sized encryption key.
    If the key is too short or too long, hash it to get 32 bytes.
    """
    key = Config.ENCRYPTION_KEY
    
    # If key is bytes and length is not 32, hash it
    if isinstance(key, bytes):
        if len(key) != 32:
            # Use SHA-256 to get exactly 32 bytes
            key = hashlib.sha256(key).digest()
    elif isinstance(key, str):
        # Convert string to bytes and hash
        key = hashlib.sha256(key.encode()).digest()
    
    return key

def encrypt_packet(packet_type, data):
    """
    Encrypt packet data with AES-256-CBC.
    
    Args:
        packet_type: Type of packet (DATA, AUTH, CONTROL)
        data: Raw data to encrypt
    
    Returns:
        bytes: [packet_type][IV(16 bytes)][encrypted_data]
    """
    # Get properly sized key
    key = get_encryption_key()
    
    # Generate random IV - 16 bytes for AES
    iv = os.urandom(16)
    
    try:
        # Create AES cipher in CBC mode with the IV
        cipher = AES.new(key, AES.MODE_CBC, iv)
        
        # Pad data to multiple of AES block size (16 bytes)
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
    """
    # Get properly sized key
    key = get_encryption_key()
    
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
    """Generate a random session key for key exchange."""
    return os.urandom(32)

def encrypt_with_session_key(key, data):
    """Encrypt data with a session key."""
    if len(key) != 32:
        key = hashlib.sha256(key).digest()
    
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_data = pad(data, AES.block_size)
    ciphertext = cipher.encrypt(padded_data)
    
    return iv + ciphertext

def decrypt_with_session_key(key, encrypted_data):
    """Decrypt data with a session key."""
    if len(key) != 32:
        key = hashlib.sha256(key).digest()
    
    iv = encrypted_data[:16]
    ciphertext = encrypted_data[16:]
    
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_data = cipher.decrypt(ciphertext)
    plaintext = unpad(padded_data, AES.block_size)
    
    return plaintext

# Quick test function
def test_encryption():
    """Test encryption/decryption."""
    test_data = b"Hello VPN!"
    print(f"Original: {test_data}")
    
    encrypted = encrypt_packet(PACKET_DATA, test_data)
    print(f"Encrypted: {encrypted[:20]}... (length: {len(encrypted)})")
    
    packet_type, decrypted = decrypt_packet(encrypted)
    print(f"Decrypted: {decrypted}")
    print(f"Packet type: {packet_type}")
    
    assert decrypted == test_data
    print("✓ Encryption test passed!")

if __name__ == "__main__":
    test_encryption()