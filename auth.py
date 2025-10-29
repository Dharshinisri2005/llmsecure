import hashlib
import time
from typing import Dict, Optional

class APIKeyManager:
    def __init__(self):
        # In production, use a database. For demo, we'll use a dictionary
        self.api_keys: Dict[str, dict] = {
            # Demo API Keys for different vulnerability tests
            "FW-DEMO-SAFE-001": {
                "name": "Safe Mode API Key",
                "permissions": ["all"],
                "rate_limit": 100,
                "created_at": time.time(),
                "is_active": True
            },
            "FW-DEMO-PII-002": {
                "name": "PII Detection Test Key",
                "permissions": ["pii_detection"],
                "rate_limit": 50,
                "created_at": time.time(),
                "is_active": True
            },
            "FW-DEMO-INJECT-003": {
                "name": "Prompt Injection Test Key",
                "permissions": ["injection_detection"],
                "rate_limit": 30,
                "created_at": time.time(),
                "is_active": True
            },
            "FW-DEMO-RATE-004": {
                "name": "Rate Limit Test Key",
                "rate_limit": 2,  # Very low for demo
                "permissions": ["all"],
                "created_at": time.time(),
                "is_active": True
            },
            "FW-DEMO-EXPIRED-005": {
                "name": "Expired Key Demo",
                "rate_limit": 100,
                "permissions": ["all"],
                "created_at": time.time() - 86400 * 365,  # 1 year ago
                "is_active": False
            }
        }
        
        self.rate_limits: Dict[str, list] = {}

    def validate_api_key(self, api_key: str) -> dict:
        """Validate API key and return key info"""
        if api_key not in self.api_keys:
            return {"valid": False, "error": "Invalid API key"}
        
        key_info = self.api_keys[api_key]
        
        if not key_info["is_active"]:
            return {"valid": False, "error": "API key expired or deactivated"}
        
        # Check rate limiting
        if not self.check_rate_limit(api_key, key_info["rate_limit"]):
            return {"valid": False, "error": "Rate limit exceeded"}
        
        return {"valid": True, "key_info": key_info}

    def check_rate_limit(self, api_key: str, limit: int) -> bool:
        """Check if request is within rate limit"""
        current_time = time.time()
        minute_ago = current_time - 60
        
        if api_key not in self.rate_limits:
            self.rate_limits[api_key] = []
        
        # Clean old requests
        self.rate_limits[api_key] = [
            req_time for req_time in self.rate_limits[api_key] 
            if req_time > minute_ago
        ]
        
        if len(self.rate_limits[api_key]) >= limit:
            return False
        
        self.rate_limits[api_key].append(current_time)
        return True

    def generate_api_key(self, name: str, permissions: list, rate_limit: int = 100) -> str:
        """Generate a new API key (for demo purposes)"""
        key_id = hashlib.sha256(f"{name}{time.time()}".encode()).hexdigest()[:8]
        api_key = f"FW-{key_id.upper()}"
        
        self.api_keys[api_key] = {
            "name": name,
            "permissions": permissions,
            "rate_limit": rate_limit,
            "created_at": time.time(),
            "is_active": True
        }
        
        return api_key

api_key_manager = APIKeyManager()