from Crypto.Cipher import AES
from Crypto.Util.Padding import pad, unpad
import os
import struct
import hashlib

from server_config import Config

PACKET_DATA = 0x01
PACKET_AUTH = 0x02
PACKET_CONTROL = 0x03

def get_encryption_key():
    key = Config.ENCRYPTION_KEY
    
    if isinstance(key, bytes):
        if len(key) != 32:
            key = hashlib.sha256(key).digest()
    elif isinstance(key, str):
        key = hashlib.sha256(key.encode()).digest()
    
    return key

def encrypt_packet(packet_type, data):
    key = get_encryption_key()
    
    iv = os.urandom(16)
    
    try:
        cipher = AES.new(key, AES.MODE_CBC, iv)
        
        padded_data = pad(data, AES.block_size)
        
        ciphertext = cipher.encrypt(padded_data)
        
        result = bytes([packet_type]) + iv + ciphertext
        
        return result
        
    except Exception as e:
        raise RuntimeError(f"Encryption failed: {e}")

def decrypt_packet(encrypted_data):
    key = get_encryption_key()
    
    if len(encrypted_data) < 17:  # 1 byte type + 16 bytes IV
        raise ValueError("Encrypted data too short")
    
    packet_type = encrypted_data[0]
    
    iv = encrypted_data[1:17]
    
    ciphertext = encrypted_data[17:]
    
    try:
        cipher = AES.new(key, AES.MODE_CBC, iv)
        
        padded_data = cipher.decrypt(ciphertext)
        
        plaintext = unpad(padded_data, AES.block_size)
        
        return packet_type, plaintext
        
    except Exception as e:
        raise RuntimeError(f"Decryption failed: {e}")

def generate_session_key():
    return os.urandom(32)

def encrypt_with_session_key(key, data):
    if len(key) != 32:
        key = hashlib.sha256(key).digest()
    
    iv = os.urandom(16)
    cipher = AES.new(key, AES.MODE_CBC, iv)
    padded_data = pad(data, AES.block_size)
    ciphertext = cipher.encrypt(padded_data)
    
    return iv + ciphertext

def decrypt_with_session_key(key, encrypted_data):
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