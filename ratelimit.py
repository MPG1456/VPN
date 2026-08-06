#!/usr/bin/env python3
# ratelimit.py - Bandwidth and quota limiting

import time
import threading
from collections import defaultdict
from datetime import datetime, timedelta
from config import Config

class RateLimiter:
    """
    Rate limiter for bandwidth control.
    
    Implements:
    1. Maximum bandwidth (bytes per second)
    2. Total quota (total bytes allowed)
    
    Uses token bucket algorithm:
    - Tokens are added at a rate of max_rate tokens per second
    - Each byte consumed uses 1 token
    - If no tokens available, request is blocked
    """
    
    def __init__(self, max_rate_bytes_per_sec, max_total_bytes, initial_quota=None):
        """
        Initialize rate limiter.
        
        Args:
            max_rate_bytes_per_sec: Maximum bytes per second
            max_total_bytes: Maximum total bytes allowed
            initial_quota: Initial quota (if different from max_total)
        """
        self.max_rate = max_rate_bytes_per_sec
        self.max_total = max_total_bytes
        self.total_used = 0
        
        # Token bucket
        self.tokens = max_rate_bytes_per_sec  # Start with full bucket
        self.last_update = time.time()
        
        self.lock = threading.Lock()
        self.stats = {
            'bytes_sent': 0,
            'bytes_received': 0,
            'start_time': time.time(),
            'last_active': time.time()
        }
    
    def allow(self, bytes_to_send):
        """
        Check if sending bytes is allowed.
        
        Returns:
            tuple: (allowed, remaining_quota, current_rate)
        """
        with self.lock:
            current_time = time.time()
            
            # Update token bucket
            time_passed = current_time - self.last_update
            if time_passed > 0:
                # Add tokens based on time passed
                new_tokens = time_passed * self.max_rate
                self.tokens = min(self.tokens + new_tokens, self.max_rate)
                self.last_update = current_time
            
            # Check total quota
            if self.total_used + bytes_to_send > self.max_total:
                remaining = self.max_total - self.total_used
                if remaining < 0:
                    remaining = 0
                return False, remaining, self._get_current_rate()
            
            # Check rate limit
            if bytes_to_send > self.tokens:
                # Not enough tokens - rate limited
                return False, self.max_total - self.total_used, self._get_current_rate()
            
            # Allow the data
            self.tokens -= bytes_to_send
            self.total_used += bytes_to_send
            self.stats['last_active'] = current_time
            
            remaining = self.max_total - self.total_used
            return True, remaining, self._get_current_rate()
    
    def _get_current_rate(self):
        """
        Calculate current data rate in bytes/sec.
        """
        elapsed = time.time() - self.stats['start_time']
        if elapsed > 0:
            total_bytes = self.stats['bytes_sent'] + self.stats['bytes_received']
            return total_bytes / elapsed
        return 0
    
    def get_remaining_quota(self):
        """Get remaining bytes available."""
        return max(0, self.max_total - self.total_used)
    
    def get_usage_percentage(self):
        """Get percentage of quota used."""
        if self.max_total == 0:
            return 0
        return (self.total_used / self.max_total) * 100
    
    def reset(self):
        """Reset the rate limiter."""
        with self.lock:
            self.tokens = self.max_rate
            self.total_used = 0
            self.last_update = time.time()
            self.stats = {
                'bytes_sent': 0,
                'bytes_received': 0,
                'start_time': time.time(),
                'last_active': time.time()
            }

class GlobalRateLimiter:
    """
    Global rate limiter that manages multiple users.
    """
    
    def __init__(self):
        self.limiters = {}  # user_id -> RateLimiter
        self.lock = threading.Lock()
    
    def get_limiter(self, user_id, max_rate=None, max_quota=None):
        """
        Get or create a rate limiter for a user.
        """
        with self.lock:
            if user_id not in self.limiters:
                if max_rate is None:
                    max_rate = Config.DEFAULT_BANDWIDTH_LIMIT
                if max_quota is None:
                    max_quota = Config.DEFAULT_QUOTA_LIMIT
                
                self.limiters[user_id] = RateLimiter(max_rate, max_quota)
            
            return self.limiters[user_id]
    
    def remove_limiter(self, user_id):
        """
        Remove a user's rate limiter.
        """
        with self.lock:
            if user_id in self.limiters:
                del self.limiters[user_id]
                return True
            return False
    
    def get_all_stats(self):
        """
        Get stats for all users.
        """
        with self.lock:
            stats = {}
            for user_id, limiter in self.limiters.items():
                stats[user_id] = {
                    'remaining_quota': limiter.get_remaining_quota(),
                    'usage_percentage': limiter.get_usage_percentage(),
                    'total_used': limiter.total_used,
                    'current_rate': limiter._get_current_rate()
                }
            return stats