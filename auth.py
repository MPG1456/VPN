#!/usr/bin/env python3
# auth.py - Authentication handshake protocol

import struct
import socket
import threading
from database import Database
from encryption import encrypt_packet, decrypt_packet, PACKET_AUTH, PACKET_DATA

# Authentication message types
AUTH_REQUEST = 0x01
AUTH_RESPONSE = 0x02
AUTH_SUCCESS = 0x00
AUTH_FAILURE = 0x01
AUTH_QUOTA_EXCEEDED = 0x02
AUTH_BANNED = 0x03

class AuthHandler:
    """
    Handles authentication handshake between client and server.
    
    Protocol flow:
    1. Client sends: [username_length:4][username][password_length:4][password]
    2. Server verifies credentials
    3. Server sends: [status:1][message_length:4][message] (optional)
    """
    
    def __init__(self, db):
        self.db = db
        self.active_sessions = {}  # session_token -> user_id
        self.session_lock = threading.Lock()
    
    def handle_client_auth(self, client_socket, client_addr):
        """
        Handle authentication from a new client.
        
        Args:
            client_socket: Socket connected to client
            client_addr: (ip, port) of client
        
        Returns:
            dict: User data if authenticated, None otherwise
        """
        try:
            # Set socket timeout for authentication
            client_socket.settimeout(10.0)  # 10 seconds to authenticate
            
            # Receive authentication request
            # First 4 bytes: length of username
            username_len_bytes = client_socket.recv(4)
            if not username_len_bytes:
                print(f"Auth: Client {client_addr} disconnected during handshake")
                return None
            
            username_len = struct.unpack('!I', username_len_bytes)[0]
            
            # Validate length
            if username_len > 255:
                print(f"Auth: Client {client_addr} sent invalid username length")
                self._send_auth_response(client_socket, AUTH_FAILURE, "Invalid username")
                return None
            
            # Receive username
            username_bytes = b''
            while len(username_bytes) < username_len:
                chunk = client_socket.recv(username_len - len(username_bytes))
                if not chunk:
                    break
                username_bytes += chunk
            
            if len(username_bytes) < username_len:
                print(f"Auth: Client {client_addr} sent incomplete username")
                return None
            
            username = username_bytes.decode('utf-8')
            
            # Receive password length
            password_len_bytes = client_socket.recv(4)
            if not password_len_bytes:
                print(f"Auth: Client {client_addr} missing password")
                return None
            
            password_len = struct.unpack('!I', password_len_bytes)[0]
            
            # Validate length
            if password_len > 255:
                self._send_auth_response(client_socket, AUTH_FAILURE, "Invalid password")
                return None
            
            # Receive password
            password_bytes = b''
            while len(password_bytes) < password_len:
                chunk = client_socket.recv(password_len - len(password_bytes))
                if not chunk:
                    break
                password_bytes += chunk
            
            if len(password_bytes) < password_len:
                print(f"Auth: Client {client_addr} sent incomplete password")
                return None
            
            password = password_bytes.decode('utf-8')
            
            # Reset timeout
            client_socket.settimeout(None)
            
            print(f"Auth: Trying to authenticate {username} from {client_addr}")
            
            # Authenticate user
            user = self.db.authenticate_user(username, password)
            
            if not user:
                self._send_auth_response(client_socket, AUTH_FAILURE, "Invalid credentials")
                print(f"Auth: Authentication failed for {username}")
                return None
            
            # Check if user is banned
            if user['is_banned']:
                self._send_auth_response(client_socket, AUTH_BANNED, "User is banned")
                print(f"Auth: User {username} is banned")
                return None
            
            # Check quota
            if user['used_quota'] >= user['total_quota']:
                self._send_auth_response(client_socket, AUTH_QUOTA_EXCEEDED, "Quota exceeded")
                print(f"Auth: User {username} has exceeded quota")
                return None
            
            # Authentication successful
            self._send_auth_response(client_socket, AUTH_SUCCESS, "Authenticated successfully")
            print(f"Auth: User {username} authenticated successfully")
            
            return user
            
        except socket.timeout:
            print(f"Auth: Client {client_addr} authentication timeout")
            client_socket.close()
            return None
        except Exception as e:
            print(f"Auth: Error during authentication: {e}")
            client_socket.close()
            return None
    
    def _send_auth_response(self, client_socket, status, message=""):
        """
        Send authentication response to client.
        
        Format: [status:1][message_length:4][message]
        """
        try:
            msg_bytes = message.encode('utf-8')
            msg_len = len(msg_bytes)
            
            response = struct.pack('!B', status)
            response += struct.pack('!I', msg_len)
            response += msg_bytes
            
            client_socket.send(response)
        except Exception as e:
            print(f"Auth: Error sending response: {e}")
    
    def create_session_token(self, user_id):
        """
        Create a session token for an authenticated client.
        """
        import secrets
        token = secrets.token_hex(32)
        
        with self.session_lock:
            self.active_sessions[token] = user_id
        
        # Also store in database
        self.db.create_vpn_session(user_id, None, None, token)
        
        return token
    
    def get_user_from_session(self, session_token):
        """
        Get user ID from session token.
        """
        with self.session_lock:
            return self.active_sessions.get(session_token)
    
    def remove_session(self, session_token):
        """
        Remove a session token.
        """
        with self.session_lock:
            if session_token in self.active_sessions:
                del self.active_sessions[session_token]
                return True
            return False
    
    def get_active_users(self):
        """
        Get all currently authenticated users.
        """
        with self.session_lock:
            return list(self.active_sessions.values())

class ClientAuth:
    """
    Client-side authentication.
    """
    
    @staticmethod
    def authenticate(server_socket, username, password):
        """
        Authenticate with the VPN server.
        
        Returns:
            bool: True if authenticated, False otherwise
        """
        try:
            # Prepare authentication message
            username_bytes = username.encode('utf-8')
            password_bytes = password.encode('utf-8')
            
            # Format: [username_len:4][username][password_len:4][password]
            auth_msg = struct.pack('!I', len(username_bytes))
            auth_msg += username_bytes
            auth_msg += struct.pack('!I', len(password_bytes))
            auth_msg += password_bytes
            
            # Send authentication request
            server_socket.send(auth_msg)
            
            # Receive response
            # Response format: [status:1][message_len:4][message]
            status_byte = server_socket.recv(1)
            if not status_byte:
                return False
            
            status = status_byte[0]
            
            # Read message length
            msg_len_bytes = server_socket.recv(4)
            if not msg_len_bytes:
                return False
            
            msg_len = struct.unpack('!I', msg_len_bytes)[0]
            
            # Read message
            msg_bytes = b''
            while len(msg_bytes) < msg_len:
                chunk = server_socket.recv(msg_len - len(msg_bytes))
                if not chunk:
                    break
                msg_bytes += chunk
            
            message = msg_bytes.decode('utf-8') if msg_bytes else ""
            
            if status == AUTH_SUCCESS:
                print(f"✓ Authentication successful: {message}")
                return True
            elif status == AUTH_FAILURE:
                print(f"✗ Authentication failed: {message}")
                return False
            elif status == AUTH_QUOTA_EXCEEDED:
                print(f"✗ Quota exceeded: {message}")
                return False
            elif status == AUTH_BANNED:
                print(f"✗ User banned: {message}")
                return False
            else:
                print(f"✗ Unknown authentication status: {status}")
                return False
                
        except Exception as e:
            print(f"✗ Authentication error: {e}")
            return False