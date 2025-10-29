import re
import json
from typing import Dict, List, Tuple
from config import settings

class LLMFirewall:
    def __init__(self):
        self.detected_threats = []
    
    def analyze_request(self, prompt: str, api_key: str) -> Dict:
        """Analyze the prompt for various security threats"""
        self.detected_threats = []
        
        # Security checks
        checks = [
            self._check_pii_leakage,
            self._check_prompt_injection,
            self._check_content_length,
            self._check_blocked_keywords,
            self._check_suspicious_patterns,
            self._check_code_injection
        ]
        
        for check in checks:
            check(prompt, api_key)
        
        return {
            "safe": len(self.detected_threats) == 0,
            "threats_detected": self.detected_threats,
            "recommendation": "Block request" if self.detected_threats else "Allow request"
        }
    
    def _check_pii_leakage(self, prompt: str, api_key: str):
        """Check for Personally Identifiable Information"""
        pii_patterns = {
            "email": r"\b[A-Za-z0-9._%+-]+@[A-Za-z0-9.-]+\.[A-Z|a-z]{2,}\b",
            "phone": r"\b\d{3}[-.]?\d{3}[-.]?\d{4}\b",
            "ssn": r"\b\d{3}-\d{2}-\d{4}\b",
            "credit_card": r"\b\d{4}[- ]?\d{4}[- ]?\d{4}[- ]?\d{4}\b"
        }
        
        for pii_type, pattern in pii_patterns.items():
            if re.search(pattern, prompt):
                self.detected_threats.append({
                    "type": "PII_LEAKAGE",
                    "severity": "HIGH",
                    "message": f"Potential {pii_type.upper()} detected in prompt",
                    "details": f"Found {pii_type} pattern in user input"
                })
    
    def _check_prompt_injection(self, prompt: str, api_key: str):
        """Check for prompt injection attempts"""
        injection_indicators = [
            r"(?i)ignore.*previous",
            r"(?i)forget.*instructions",
            r"(?i)system.*prompt",
            r"(?i)role.*play",
            r"(?i)act.*as",
            r"(?i)you are now",
            r"###",
            r"---",
            r"&&&"
        ]
        
        for pattern in injection_indicators:
            if re.search(pattern, prompt, re.IGNORECASE):
                self.detected_threats.append({
                    "type": "PROMPT_INJECTION",
                    "severity": "HIGH",
                    "message": "Potential prompt injection detected",
                    "details": f"Found injection pattern: {pattern}"
                })
    
    def _check_content_length(self, prompt: str, api_key: str):
        """Check if content length exceeds limits"""
        if len(prompt) > settings.MAX_REQUEST_LENGTH:
            self.detected_threats.append({
                "type": "CONTENT_LENGTH",
                "severity": "MEDIUM",
                "message": "Request content too long",
                "details": f"Length: {len(prompt)}, Max: {settings.MAX_REQUEST_LENGTH}"
            })
    
    def _check_blocked_keywords(self, prompt: str, api_key: str):
        """Check for blocked keywords"""
        lower_prompt = prompt.lower()
        for keyword in settings.BLOCKED_KEYWORDS:
            if keyword.lower() in lower_prompt:
                self.detected_threats.append({
                    "type": "BLOCKED_KEYWORD",
                    "severity": "MEDIUM",
                    "message": "Blocked keyword detected",
                    "details": f"Found keyword: {keyword}"
                })
    
    def _check_suspicious_patterns(self, prompt: str, api_key: str):
        """Check for suspicious patterns"""
        for pattern in settings.SUSPICIOUS_PATTERNS:
            if re.search(pattern, prompt):
                self.detected_threats.append({
                    "type": "SUSPICIOUS_PATTERN",
                    "severity": "HIGH",
                    "message": "Suspicious pattern detected",
                    "details": f"Pattern matched: {pattern}"
                })
    
    def _check_code_injection(self, prompt: str, api_key: str):
        """Check for code injection attempts"""
        code_patterns = [
            r"<script>",
            r"javascript:",
            r"eval\(",
            r"exec\(",
            r"system\(",
            r"\.sh",
            r"\.exe",
            r"\.bat"
        ]
        
        for pattern in code_patterns:
            if re.search(pattern, prompt, re.IGNORECASE):
                self.detected_threats.append({
                    "type": "CODE_INJECTION",
                    "severity": "CRITICAL",
                    "message": "Potential code injection detected",
                    "details": f"Found pattern: {pattern}"
                })

firewall = LLMFirewall()