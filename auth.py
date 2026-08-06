import struct
import socket
import threading
from database import Database
from encryption import encrypt_packet, decrypt_packet, PACKET_AUTH, PACKET_DATA

AUTH_REQUEST = 0x01
AUTH_RESPONSE = 0x02
AUTH_SUCCESS = 0x00
AUTH_FAILURE = 0x01
AUTH_QUOTA_EXCEEDED = 0x02
AUTH_BANNED = 0x03

class AuthHandler:
    def __init__(self, db):
        self.db = db
        self.active_sessions = {}
        self.session_lock = threading.Lock()
    
    def handle_client_auth(self, client_socket, client_addr):
        try:
            client_socket.settimeout(10.0)

            username_len_bytes = client_socket.recv(4)
            if not username_len_bytes:
                print(f"Auth: Client {client_addr} disconnected during handshake")
                return None
            
            username_len = struct.unpack('!I', username_len_bytes)[0]
            
            if username_len > 255:
                print(f"Auth: Client {client_addr} sent invalid username length")
                self._send_auth_response(client_socket, AUTH_FAILURE, "Invalid username")
                return None
            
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
            
            password_len_bytes = client_socket.recv(4)
            if not password_len_bytes:
                print(f"Auth: Client {client_addr} missing password")
                return None
            
            password_len = struct.unpack('!I', password_len_bytes)[0]
            
            if password_len > 255:
                self._send_auth_response(client_socket, AUTH_FAILURE, "Invalid password")
                return None
            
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
            
            client_socket.settimeout(None)
            
            print(f"Auth: Trying to authenticate {username} from {client_addr}")
            
            user = self.db.authenticate_user(username, password)
            
            if not user:
                self._send_auth_response(client_socket, AUTH_FAILURE, "Invalid credentials")
                print(f"Auth: Authentication failed for {username}")
                return None
            
            if user['is_banned']:
                self._send_auth_response(client_socket, AUTH_BANNED, "User is banned")
                print(f"Auth: User {username} is banned")
                return None
            
            if user['used_quota'] >= user['total_quota']:
                self._send_auth_response(client_socket, AUTH_QUOTA_EXCEEDED, "Quota exceeded")
                print(f"Auth: User {username} has exceeded quota")
                return None
            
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
        import secrets
        token = secrets.token_hex(32)
        
        with self.session_lock:
            self.active_sessions[token] = user_id
        
        self.db.create_vpn_session(user_id, None, None, token)
        
        return token
    
    def get_user_from_session(self, session_token):
        with self.session_lock:
            return self.active_sessions.get(session_token)
    
    def remove_session(self, session_token):
        with self.session_lock:
            if session_token in self.active_sessions:
                del self.active_sessions[session_token]
                return True
            return False
    
    def get_active_users(self):
        with self.session_lock:
            return list(self.active_sessions.values())

class ClientAuth:    
    @staticmethod
    def authenticate(server_socket, username, password):
        try:
            username_bytes = username.encode('utf-8')
            password_bytes = password.encode('utf-8')
            
            auth_msg = struct.pack('!I', len(username_bytes))
            auth_msg += username_bytes
            auth_msg += struct.pack('!I', len(password_bytes))
            auth_msg += password_bytes
            
            server_socket.send(auth_msg)
            
            status_byte = server_socket.recv(1)
            if not status_byte:
                return False
            
            status = status_byte[0]
            
            msg_len_bytes = server_socket.recv(4)
            if not msg_len_bytes:
                return False
            
            msg_len = struct.unpack('!I', msg_len_bytes)[0]
            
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