import time
import threading
from collections import defaultdict
from datetime import datetime, timedelta
from server_config import Config

class RateLimiter:
    def __init__(self, max_rate_bytes_per_sec, max_total_bytes, initial_quota=None):
        self.max_rate = max_rate_bytes_per_sec
        self.max_total = max_total_bytes
        self.total_used = 0
        
        self.tokens = max_rate_bytes_per_sec
        self.last_update = time.time()
        
        self.lock = threading.Lock()
        self.stats = {
            'bytes_sent': 0,
            'bytes_received': 0,
            'start_time': time.time(),
            'last_active': time.time()
        }
    
    def allow(self, bytes_to_send):
        with self.lock:
            current_time = time.time()
            
            time_passed = current_time - self.last_update
            if time_passed > 0:
                new_tokens = time_passed * self.max_rate
                self.tokens = min(self.tokens + new_tokens, self.max_rate)
                self.last_update = current_time
            
            if self.total_used + bytes_to_send > self.max_total:
                remaining = self.max_total - self.total_used
                if remaining < 0:
                    remaining = 0
                return False, remaining, self._get_current_rate()
            
            if bytes_to_send > self.tokens:
                return False, self.max_total - self.total_used, self._get_current_rate()
            
            self.tokens -= bytes_to_send
            self.total_used += bytes_to_send
            self.stats['last_active'] = current_time
            
            remaining = self.max_total - self.total_used
            return True, remaining, self._get_current_rate()
    
    def _get_current_rate(self):
        elapsed = time.time() - self.stats['start_time']
        if elapsed > 0:
            total_bytes = self.stats['bytes_sent'] + self.stats['bytes_received']
            return total_bytes / elapsed
        return 0
    
    def get_remaining_quota(self):
        return max(0, self.max_total - self.total_used)
    
    def get_usage_percentage(self):
        if self.max_total == 0:
            return 0
        return (self.total_used / self.max_total) * 100
    
    def reset(self):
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
    def __init__(self):
        self.limiters = {}
        self.lock = threading.Lock()
    
    def get_limiter(self, user_id, max_rate=None, max_quota=None):
        with self.lock:
            if user_id not in self.limiters:
                if max_rate is None:
                    max_rate = Config.DEFAULT_BANDWIDTH_LIMIT
                if max_quota is None:
                    max_quota = Config.DEFAULT_QUOTA_LIMIT
                
                self.limiters[user_id] = RateLimiter(max_rate, max_quota)
            
            return self.limiters[user_id]
    
    def remove_limiter(self, user_id):
        with self.lock:
            if user_id in self.limiters:
                del self.limiters[user_id]
                return True
            return False
    
    def get_all_stats(self):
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