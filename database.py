#!/usr/bin/env python3
# database.py - SQLite database operations

import sqlite3
import hashlib
import secrets
import time
from datetime import datetime, timedelta
from contextlib import contextmanager
from config import Config

class Database:
    """
    Database manager for VPN user data and traffic logging.
    Uses SQLite for simplicity - no external database server needed.
    """
    
    def __init__(self, db_path=None):
        if db_path is None:
            db_path = Config.DATABASE_PATH
        self.db_path = db_path
        self._init_database()
    
    @contextmanager
    def get_connection(self):
        """
        Context manager for database connections.
        Ensures connections are always closed.
        
        Usage:
            with db.get_connection() as conn:
                cursor = conn.cursor()
                cursor.execute("SELECT * FROM users")
        """
        conn = sqlite3.connect(self.db_path)
        conn.row_factory = sqlite3.Row  # Access columns by name
        try:
            yield conn
        finally:
            conn.close()
    
    def _init_database(self):
        """
        Create all tables if they don't exist.
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            # ---------- Users Table ----------
            # Stores all user account information
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                total_quota INTEGER DEFAULT 2147483648,   -- 2 GB in bytes
                used_quota INTEGER DEFAULT 0,
                bandwidth_limit INTEGER DEFAULT 1048576,  -- 1 MB/s
                is_active BOOLEAN DEFAULT 1,
                is_banned BOOLEAN DEFAULT 0,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_login TIMESTAMP
            )
            ''')
            
            # ---------- Sessions Table ----------
            # Stores active web sessions
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                session_token TEXT UNIQUE NOT NULL,
                is_remember_me BOOLEAN DEFAULT 0,
                expires_at TIMESTAMP NOT NULL,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                last_active TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            ''')
            
            # ---------- VPN Sessions Table ----------
            # Stores active VPN tunnel sessions
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS vpn_sessions (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                session_token TEXT UNIQUE,
                client_ip TEXT,
                client_port INTEGER,
                start_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                end_time TIMESTAMP,
                bytes_sent INTEGER DEFAULT 0,
                bytes_received INTEGER DEFAULT 0,
                is_active BOOLEAN DEFAULT 1,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            ''')
            
            # ---------- Traffic History Table ----------
            # Logs all destination connections
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS traffic_history (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                timestamp TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                dest_ip TEXT NOT NULL,
                dest_port INTEGER,
                dest_domain TEXT,
                protocol INTEGER,
                bytes_sent INTEGER,
                bytes_received INTEGER,
                request_type TEXT,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            ''')
            
            # ---------- Quota Requests Table ----------
            # Tracks quota purchase/request history
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS quota_requests (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                user_id INTEGER NOT NULL,
                requested_amount INTEGER NOT NULL,
                status TEXT DEFAULT 'pending',
                approved_by INTEGER,
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
                processed_at TIMESTAMP,
                FOREIGN KEY(user_id) REFERENCES users(id) ON DELETE CASCADE
            )
            ''')
            
            # ---------- Admin Users Table ----------
            # System administrators
            cursor.execute('''
            CREATE TABLE IF NOT EXISTS admin_users (
                id INTEGER PRIMARY KEY AUTOINCREMENT,
                username TEXT UNIQUE NOT NULL,
                password_hash TEXT NOT NULL,
                salt TEXT NOT NULL,
                role TEXT DEFAULT 'admin',
                created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
            )
            ''')
            
            # Create default admin if none exists
            cursor.execute("SELECT COUNT(*) FROM admin_users")
            if cursor.fetchone()[0] == 0:
                # Default admin: username 'admin', password 'admin123'
                salt = secrets.token_hex(16)
                password_hash = hashlib.sha256((salt + 'admin123').encode()).hexdigest()
                cursor.execute(
                    "INSERT INTO admin_users (username, password_hash, salt) VALUES (?, ?, ?)",
                    ('admin', password_hash, salt)
                )
                print("✓ Created default admin user: admin / admin123")
            
            conn.commit()
            print(f"✓ Database initialized: {self.db_path}")
    
    # ==================== User Operations ====================
    
    def create_user(self, username, password, quota=None, bandwidth=None):
        """
        Create a new user account.
        
        Args:
            username: Unique username
            password: Plain text password (will be hashed)
            quota: Total data limit in bytes (default: 2GB)
            bandwidth: Speed limit in bytes/sec (default: 1MB/s)
        
        Returns:
            int: User ID if successful, None if username exists
        """
        # Hash password with salt
        salt = secrets.token_hex(16)
        password_hash = hashlib.sha256((salt + password).encode()).hexdigest()
        
        if quota is None:
            quota = Config.DEFAULT_QUOTA_LIMIT
        if bandwidth is None:
            bandwidth = Config.DEFAULT_BANDWIDTH_LIMIT
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute("""
                    INSERT INTO users (username, password_hash, salt, total_quota, bandwidth_limit)
                    VALUES (?, ?, ?, ?, ?)
                """, (username, password_hash, salt, quota, bandwidth))
                conn.commit()
                user_id = cursor.lastrowid
                print(f"✓ Created user: {username} (ID: {user_id})")
                return user_id
            except sqlite3.IntegrityError:
                print(f"✗ Username already exists: {username}")
                return None
    
    def authenticate_user(self, username, password):
        """
        Authenticate a user with username and password.
        
        Returns:
            dict: User data if authenticated and active, None otherwise
        """
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT id, username, password_hash, salt, total_quota, used_quota, 
                       bandwidth_limit, is_active, is_banned
                FROM users 
                WHERE username = ?
            """, (username,))
            user = cursor.fetchone()
            
            if not user:
                return None
            
            # Convert to dict for easier access
            user_dict = dict(user)
            
            # Check if user is banned or inactive
            if not user_dict['is_active'] or user_dict['is_banned']:
                print(f"✗ User {username} is {'banned' if user_dict['is_banned'] else 'inactive'}")
                return None
            
            # Verify password
            password_hash = hashlib.sha256((user_dict['salt'] + password).encode()).hexdigest()
            if password_hash != user_dict['password_hash']:
                print(f"✗ Invalid password for {username}")
                return None
            
            # Check quota
            if user_dict['used_quota'] >= user_dict['total_quota']:
                print(f"✗ User {username} has exhausted quota")
                return None
            
            # Update last login
            cursor.execute(
                "UPDATE users SET last_login = CURRENT_TIMESTAMP WHERE id = ?",
                (user_dict['id'],)
            )
            conn.commit()
            
            return user_dict
    
    def get_user(self, user_id):
        """Get user by ID."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE id = ?", (user_id,))
            user = cursor.fetchone()
            return dict(user) if user else None
    
    def get_user_by_username(self, username):
        """Get user by username."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("SELECT * FROM users WHERE username = ?", (username,))
            user = cursor.fetchone()
            return dict(user) if user else None
    
    def update_user_quota(self, user_id, used_bytes):
        """Update user's used quota."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE users SET used_quota = used_quota + ? WHERE id = ?",
                (used_bytes, user_id)
            )
            conn.commit()
            
            # Check if quota exceeded
            cursor.execute(
                "SELECT used_quota, total_quota FROM users WHERE id = ?",
                (user_id,)
            )
            used, total = cursor.fetchone()
            if used >= total:
                cursor.execute(
                    "UPDATE users SET is_active = 0 WHERE id = ?",
                    (user_id,)
                )
                conn.commit()
                print(f"⚠ User {user_id} has exhausted quota")
    
    def ban_user(self, user_id):
        """Ban a user."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE users SET is_banned = 1, is_active = 0 WHERE id = ?",
                (user_id,)
            )
            conn.commit()
            print(f"✓ Banned user {user_id}")
    
    def unban_user(self, user_id):
        """Unban a user."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute(
                "UPDATE users SET is_banned = 0, is_active = 1 WHERE id = ?",
                (user_id,)
            )
            conn.commit()
            print(f"✓ Unbanned user {user_id}")
    
    # ==================== Session Operations ====================
    
    def create_vpn_session(self, user_id, client_ip, client_port, session_token=None):
        """Record a new VPN session."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO vpn_sessions (user_id, client_ip, client_port, session_token)
                VALUES (?, ?, ?, ?)
            """, (user_id, client_ip, client_port, session_token))
            conn.commit()
            return cursor.lastrowid
    
    def end_vpn_session(self, session_id):
        """End a VPN session."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                UPDATE vpn_sessions SET end_time = CURRENT_TIMESTAMP, is_active = 0
                WHERE id = ?
            """, (session_id,))
            conn.commit()
    
    def get_active_vpn_sessions(self):
        """Get all active VPN sessions."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT v.*, u.username 
                FROM vpn_sessions v
                JOIN users u ON v.user_id = u.id
                WHERE v.is_active = 1
            """)
            return [dict(row) for row in cursor.fetchall()]
    
    # ==================== Traffic Logging ====================
    
    def log_traffic(self, user_id, dest_ip, dest_port, dest_domain, protocol, bytes_sent, bytes_recv=0, request_type=None):
        """Log traffic history."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO traffic_history 
                (user_id, dest_ip, dest_port, dest_domain, protocol, bytes_sent, bytes_received, request_type)
                VALUES (?, ?, ?, ?, ?, ?, ?, ?)
            """, (user_id, dest_ip, dest_port, dest_domain, protocol, bytes_sent, bytes_recv, request_type))
            conn.commit()
    
    def get_traffic_history(self, user_id=None, limit=100):
        """Get traffic history for a user or all users."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if user_id:
                cursor.execute("""
                    SELECT t.*, u.username 
                    FROM traffic_history t
                    JOIN users u ON t.user_id = u.id
                    WHERE t.user_id = ?
                    ORDER BY t.timestamp DESC
                    LIMIT ?
                """, (user_id, limit))
            else:
                cursor.execute("""
                    SELECT t.*, u.username 
                    FROM traffic_history t
                    JOIN users u ON t.user_id = u.id
                    ORDER BY t.timestamp DESC
                    LIMIT ?
                """, (limit,))
            return [dict(row) for row in cursor.fetchall()]
    
    # ==================== Quota Requests ====================
    
    def create_quota_request(self, user_id, amount):
        """Create a new quota request."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                INSERT INTO quota_requests (user_id, requested_amount)
                VALUES (?, ?)
            """, (user_id, amount))
            conn.commit()
            request_id = cursor.lastrowid
            
            # Auto-approve for simplicity
            self.approve_quota_request(request_id, None)
            return request_id
    
    def approve_quota_request(self, request_id, admin_id=None):
        """Approve a quota request and update user quota."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT user_id, requested_amount FROM quota_requests WHERE id = ?
            """, (request_id,))
            request = cursor.fetchone()
            if not request:
                return False
            
            user_id, amount = request
            
            # Update quota request status
            cursor.execute("""
                UPDATE quota_requests SET status = 'approved', processed_at = CURRENT_TIMESTAMP, approved_by = ?
                WHERE id = ?
            """, (admin_id, request_id))
            
            # Add quota to user
            cursor.execute(
                "UPDATE users SET total_quota = total_quota + ? WHERE id = ?",
                (amount, user_id)
            )
            
            # Reactivate user if they were disabled
            cursor.execute(
                "UPDATE users SET is_active = 1 WHERE id = ? AND used_quota < total_quota",
                (user_id,)
            )
            
            conn.commit()
            print(f"✓ Approved quota request {request_id} for user {user_id}: +{amount} bytes")
            return True
    
    def get_quota_requests(self, user_id=None, status=None):
        """Get quota requests."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            if user_id and status:
                cursor.execute("""
                    SELECT * FROM quota_requests WHERE user_id = ? AND status = ?
                    ORDER BY created_at DESC
                """, (user_id, status))
            elif user_id:
                cursor.execute("""
                    SELECT * FROM quota_requests WHERE user_id = ?
                    ORDER BY created_at DESC
                """, (user_id,))
            else:
                cursor.execute("""
                    SELECT * FROM quota_requests ORDER BY created_at DESC
                """)
            return [dict(row) for row in cursor.fetchall()]
    
    # ==================== Admin Functions ====================
    
    def authenticate_admin(self, username, password):
        """Authenticate admin user."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            cursor.execute("""
                SELECT id, username, password_hash, salt, role
                FROM admin_users
                WHERE username = ?
            """, (username,))
            admin = cursor.fetchone()
            
            if not admin:
                return None
            
            admin_dict = dict(admin)
            password_hash = hashlib.sha256((admin_dict['salt'] + password).encode()).hexdigest()
            
            if password_hash == admin_dict['password_hash']:
                return admin_dict
            return None
    
    def create_admin(self, username, password, role='admin'):
        """Create a new admin user."""
        salt = secrets.token_hex(16)
        password_hash = hashlib.sha256((salt + password).encode()).hexdigest()
        
        with self.get_connection() as conn:
            cursor = conn.cursor()
            try:
                cursor.execute("""
                    INSERT INTO admin_users (username, password_hash, salt, role)
                    VALUES (?, ?, ?, ?)
                """, (username, password_hash, salt, role))
                conn.commit()
                return cursor.lastrowid
            except sqlite3.IntegrityError:
                return None
    
    # ==================== Stats ====================
    
    def get_stats(self):
        """Get overall system statistics."""
        with self.get_connection() as conn:
            cursor = conn.cursor()
            
            stats = {}
            
            # Total users
            cursor.execute("SELECT COUNT(*) FROM users")
            stats['total_users'] = cursor.fetchone()[0]
            
            # Active users
            cursor.execute("SELECT COUNT(*) FROM users WHERE is_active = 1")
            stats['active_users'] = cursor.fetchone()[0]
            
            # Banned users
            cursor.execute("SELECT COUNT(*) FROM users WHERE is_banned = 1")
            stats['banned_users'] = cursor.fetchone()[0]
            
            # Active VPN sessions
            cursor.execute("SELECT COUNT(*) FROM vpn_sessions WHERE is_active = 1")
            stats['active_sessions'] = cursor.fetchone()[0]
            
            # Total traffic today
            cursor.execute("""
                SELECT SUM(bytes_sent + bytes_received) 
                FROM traffic_history 
                WHERE date(timestamp) = date('now')
            """)
            total = cursor.fetchone()[0]
            stats['today_traffic'] = total or 0
            
            # Total quota used
            cursor.execute("SELECT SUM(used_quota) FROM users")
            stats['total_used_quota'] = cursor.fetchone()[0] or 0
            
            return stats