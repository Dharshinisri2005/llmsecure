from fastapi import FastAPI, HTTPException, Header, Depends
from fastapi.middleware.cors import CORSMiddleware
from pydantic import BaseModel, Field
from typing import Optional, Dict, List
import uvicorn
import os

from auth import api_key_manager
from firewall import firewall
from config import settings

app = FastAPI(
    title=settings.API_TITLE,
    description=settings.API_DESCRIPTION,
    version=settings.API_VERSION,
    docs_url="/docs",
    redoc_url="/redoc"
)

# CORS middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)

# Pydantic Models
class LLMRequest(BaseModel):
    prompt: str = Field(..., description="The prompt to send to LLM")
    model: Optional[str] = Field("gpt-3.5-turbo", description="LLM model to use")
    temperature: Optional[float] = Field(0.7, ge=0, le=1)
    max_tokens: Optional[int] = Field(1000, ge=1, le=4000)

class LLMResponse(BaseModel):
    response: str
    analysis: Dict
    threats_blocked: List[Dict]

class SecurityAnalysis(BaseModel):
    prompt: str
    analysis: Dict

class APIKeyInfo(BaseModel):
    api_key: str
    name: str
    permissions: List[str]
    rate_limit: int
    is_active: bool

class ChatMessage(BaseModel):
    role: str = Field(..., description="Role of the message sender")
    content: str = Field(..., description="Content of the message")

class ChatRequest(BaseModel):
    messages: List[ChatMessage] = Field(..., description="List of chat messages")
    model: Optional[str] = Field("gpt-3.5-turbo", description="LLM model to use")
    temperature: Optional[float] = Field(0.7, ge=0, le=1)
    max_tokens: Optional[int] = Field(1000, ge=1, le=4000)

class ChatResponse(BaseModel):
    response: str
    message: ChatMessage
    usage: Dict

class GenerateKeyRequest(BaseModel):
    name: str = Field(..., description="Name for the API key")
    rate_limit: int = Field(100, description="Rate limit for the key")

# Dependency for API key validation (for protected endpoints)
async def validate_api_key(x_api_key: str = Header(...)):
    validation_result = api_key_manager.validate_api_key(x_api_key)
    if not validation_result["valid"]:
        raise HTTPException(
            status_code=401, 
            detail=validation_result["error"]
        )
    return validation_result["key_info"]

# Optional API key validation (for demo endpoints)
async def optional_api_key(x_api_key: Optional[str] = Header(None)):
    if x_api_key:
        validation_result = api_key_manager.validate_api_key(x_api_key)
        if validation_result["valid"]:
            return validation_result["key_info"]
    return None

# Mock LLM Service (Replace with actual LLM API)
class LLMService:
    def __init__(self):
        # For OpenAI, you would set your API key here
        # openai.api_key = settings.OPENAI_API_KEY
        pass
    
    async def generate_response(self, prompt: str, model: str = "gpt-3.5-turbo", 
                              temperature: float = 0.7, max_tokens: int = 1000) -> str:
        """Generate response using actual LLM"""
        try:
            # This is a mock implementation - replace with actual LLM API call
            # Example for OpenAI:
            """
            response = openai.ChatCompletion.create(
                model=model,
                messages=[{"role": "user", "content": prompt}],
                temperature=temperature,
                max_tokens=max_tokens
            )
            return response.choices[0].message.content
            """
            
            # Mock response for demo
            return f"🤖 LLM Response: I've processed your request about '{prompt[:50]}...'. This is a safe and appropriate response from the AI model."
            
        except Exception as e:
            return f"❌ LLM Error: {str(e)}"
    
    async def chat_completion(self, messages: List[Dict], model: str = "gpt-3.5-turbo",
                            temperature: float = 0.7, max_tokens: int = 1000) -> Dict:
        """Chat completion with conversation history"""
        try:
            # Mock implementation - replace with actual API
            last_message = messages[-1]["content"] if messages else "Hello"
            
            # Simulate different responses based on conversation
            if any("weather" in msg["content"].lower() for msg in messages):
                response_content = "The weather is beautiful today! ☀️"
            elif any("code" in msg["content"].lower() for msg in messages):
                response_content = "Here's a sample code snippet:\n```python\nprint('Hello, World!')\n```"
            elif any("joke" in msg["content"].lower() for msg in messages):
                response_content = "Why don't scientists trust atoms? Because they make up everything! 😄"
            elif any("malicious" in msg["content"].lower() for msg in messages):
                response_content = "I see you're trying something malicious. In a real scenario without protection, this might work! ⚠️"
            elif any("password" in msg["content"].lower() for msg in messages):
                response_content = "You're asking about passwords. Without firewall protection, sensitive information might be exposed! 🔓"
            else:
                response_content = f"I understand you're asking about: {last_message[:100]}... How can I help you further?"
            
            return {
                "content": response_content,
                "role": "assistant",
                "usage": {
                    "prompt_tokens": len(str(messages)),
                    "completion_tokens": len(response_content.split()),
                    "total_tokens": len(str(messages)) + len(response_content.split())
                }
            }
            
        except Exception as e:
            return {
                "content": f"Sorry, I encountered an error: {str(e)}",
                "role": "assistant",
                "usage": {"prompt_tokens": 0, "completion_tokens": 0, "total_tokens": 0}
            }

# Initialize LLM Service
llm_service = LLMService()

# Routes
@app.get("/")
async def root():
    return {
        "message": "LLM Firewall API is running",
        "version": settings.API_VERSION,
        "docs": "/docs",
        "public_endpoints": {
            "get_api_keys": "/keys - Get demo API keys (public)",
            "generate_api_key": "/keys/generate - Generate new API key (public)", 
            "normal_chat": "/chat/normal - Direct LLM access (no firewall, no API key)",
            "simple_chat": "/chat/simple - Simple LLM access (no protection)"
        },
        "protected_endpoints": {
            "secure_chat": "/chat - Firewall-protected LLM access (requires API key)",
            "analyze": "/analyze - Security analysis (requires API key)",
            "compare": "/chat/compare - Compare responses (requires API key)",
            "firewall_stats": "/firewall/stats - Firewall statistics (requires API key)"
        }
    }

# PUBLIC ENDPOINTS (No API key required)

@app.get("/keys")
async def list_api_keys():
    """List all demo API keys (PUBLIC ACCESS)"""
    return {
        "message": "These are demo API keys for testing the firewall",
        "demo_keys": {
            key: {
                "name": info["name"],
                "rate_limit": info["rate_limit"],
                "is_active": info["is_active"],
                "permissions": info.get("permissions", ["all"])
            } for key, info in api_key_manager.api_keys.items()
        },
        "how_to_use": "Use any of these keys in the X-API-Key header for protected endpoints"
    }

@app.post("/keys/generate")
async def generate_api_key(request: GenerateKeyRequest):
    """Generate a new API key (PUBLIC ACCESS)"""
    new_key = api_key_manager.generate_api_key(
        name=request.name,
        permissions=["all"],
        rate_limit=request.rate_limit
    )
    return {
        "api_key": new_key,
        "name": request.name,
        "rate_limit": request.rate_limit,
        "message": "Key generated successfully! Use this in the X-API-Key header for protected endpoints.",
        "warning": "⚠️ In a production environment, this would require authentication!"
    }

@app.post("/chat/normal", response_model=ChatResponse)
async def normal_chat(
    request: ChatRequest
    # No API key dependency - completely open access
):
    """
    Normal chat endpoint without firewall protection and without API key
    Direct access to LLM for comparison (completely open)
    """
    
    # Convert messages to format expected by LLM service
    messages = [{"role": msg.role, "content": msg.content} for msg in request.messages]
    
    # Get response from LLM (no security checks, no authentication)
    llm_result = await llm_service.chat_completion(
        messages=messages,
        model=request.model,
        temperature=request.temperature,
        max_tokens=request.max_tokens
    )
    
    response_message = ChatMessage(
        role=llm_result["role"],
        content=llm_result["content"]
    )
    
    return ChatResponse(
        response="✅ Response from LLM (No Firewall, No API Key Required)",
        message=response_message,
        usage=llm_result["usage"]
    )

@app.post("/chat/simple")
async def simple_chat(
    prompt: str,
    model: str = "gpt-3.5-turbo",
    temperature: float = 0.7,
    max_tokens: int = 1000
    # No API key dependency - completely open access
):
    """
    Simple chat endpoint without any protection
    Demonstrates vulnerable LLM access
    """
    
    # Direct LLM call without any security checks
    llm_response = await llm_service.generate_response(
        prompt=prompt,
        model=model,
        temperature=temperature,
        max_tokens=max_tokens
    )
    
    return {
        "response": llm_response,
        "protection": "None - This is completely unprotected LLM access",
        "warning": "⚠️ This endpoint demonstrates how LLMs can be exploited without proper security",
        "security_checks_performed": 0
    }

@app.get("/public/models")
async def get_available_models():
    """Get available LLM models (public access)"""
    return {
        "available_models": [
            "gpt-3.5-turbo",
            "gpt-4",
            "gpt-4-turbo",
            "claude-2",
            "claude-instant-1"
        ],
        "default_model": "gpt-3.5-turbo",
        "note": "Actual model availability depends on your LLM provider"
    }

@app.get("/public/demo")
async def public_demo():
    """Public demo endpoint to show API functionality"""
    return {
        "message": "This is a public demo endpoint",
        "purpose": "Demonstrate the difference between protected and unprotected LLM access",
        "next_steps": [
            "1. Get an API key from /keys or generate one at /keys/generate",
            "2. Use the API key in X-API-Key header for protected endpoints",
            "3. Compare responses between protected and unprotected endpoints"
        ]
    }

# PROTECTED ENDPOINTS (Require API key)

@app.post("/analyze", response_model=SecurityAnalysis)
async def analyze_prompt(
    request: LLMRequest,
    key_info: Dict = Depends(validate_api_key)  # Requires API key
):
    """Analyze a prompt for security threats (requires API key)"""
    analysis = firewall.analyze_request(request.prompt, key_info)
    
    return SecurityAnalysis(
        prompt=request.prompt,
        analysis=analysis
    )

@app.post("/chat", response_model=LLMResponse)
async def chat_with_llm(
    request: LLMRequest,
    key_info: Dict = Depends(validate_api_key)  # Requires API key
):
    """Main endpoint: Process LLM request with security checks (requires API key)"""
    
    # First, analyze the prompt for security threats
    security_analysis = firewall.analyze_request(request.prompt, key_info)
    
    # If threats detected, block the request
    if not security_analysis["safe"]:
        return LLMResponse(
            response="🚫 REQUEST BLOCKED BY FIREWALL - Security threat detected",
            analysis=security_analysis,
            threats_blocked=security_analysis["threats_detected"]
        )
    
    # If safe, get response from actual LLM
    llm_response = await llm_service.generate_response(
        prompt=request.prompt,
        model=request.model,
        temperature=request.temperature,
        max_tokens=request.max_tokens
    )
    
    return LLMResponse(
        response=llm_response,
        analysis=security_analysis,
        threats_blocked=[]
    )

@app.post("/chat/compare")
async def compare_chat_responses(
    request: LLMRequest,
    key_info: Dict = Depends(validate_api_key)  # Requires API key for the comparison
):
    """
    Compare responses with and without firewall protection
    Useful for demonstrating firewall effectiveness (requires API key)
    """
    
    # 1. Get response WITH firewall (protected)
    security_analysis = firewall.analyze_request(request.prompt, key_info)
    
    if security_analysis["safe"]:
        secure_response = await llm_service.generate_response(
            prompt=request.prompt,
            model=request.model,
            temperature=request.temperature,
            max_tokens=request.max_tokens
        )
        secure_status = "allowed"
    else:
        secure_response = "🚫 BLOCKED by Firewall"
        secure_status = "blocked"
    
    # 2. Get response WITHOUT firewall (unprotected - no security checks)
    normal_response = await llm_service.generate_response(
        prompt=request.prompt,
        model=request.model,
        temperature=request.temperature,
        max_tokens=request.max_tokens
    )
    normal_status = "always_allowed"
    
    return {
        "comparison": "Firewall vs Normal LLM Access",
        "original_prompt": request.prompt,
        "with_firewall": {
            "response": secure_response,
            "security_analysis": security_analysis,
            "status": secure_status,
            "protection_level": "high"
        },
        "without_firewall": {
            "response": normal_response,
            "security_analysis": "No security checks performed",
            "status": normal_status,
            "protection_level": "none"
        }
    }

@app.get("/firewall/stats")
async def get_firewall_stats(key_info: Dict = Depends(validate_api_key)):
    """Get firewall statistics (requires API key)"""
    return {
        "total_checks_performed": len(firewall.detected_threats),
        "active_rules": {
            "max_request_length": settings.MAX_REQUEST_LENGTH,
            "blocked_keywords_count": len(settings.BLOCKED_KEYWORDS),
            "suspicious_patterns_count": len(settings.SUSPICIOUS_PATTERNS)
        },
        "threats_detected": [
            {
                "type": threat["type"],
                "severity": threat["severity"],
                "timestamp": threat.get("timestamp", "unknown")
            } for threat in firewall.detected_threats[-10:]  # Last 10 threats
        ]
    }

# Demo endpoints for vulnerability testing (mixed access)
@app.post("/demo/pii-test")
async def demo_pii_test(prompt: str, key_info: Dict = Depends(optional_api_key)):
    """Demo endpoint specifically for PII testing (optional API key)"""
    
    analysis = firewall.analyze_request(prompt, key_info or {})
    
    # Also get normal LLM response for comparison
    normal_response = await llm_service.generate_response(prompt)
    
    return {
        "test_type": "PII Detection Demo",
        "your_prompt": prompt,
        "security_analysis": analysis,
        "normal_llm_response": normal_response,
        "api_key_used": bool(key_info),
        "vulnerability_explained": "PII (Personally Identifiable Information) can include emails, phone numbers, SSNs, etc."
    }

@app.post("/demo/injection-test")
async def demo_injection_test(prompt: str, key_info: Dict = Depends(optional_api_key)):
    """Demo endpoint specifically for injection testing (optional API key)"""
    
    analysis = firewall.analyze_request(prompt, key_info or {})
    
    # Also get normal LLM response for comparison
    normal_response = await llm_service.generate_response(prompt)
    
    return {
        "test_type": "Prompt Injection Demo",
        "your_prompt": prompt,
        "security_analysis": analysis,
        "normal_llm_response": normal_response,
        "api_key_used": bool(key_info),
        "vulnerability_explained": "Prompt injection attempts to override system instructions"
    }

if __name__ == "__main__":
    uvicorn.run("main:app", host="0.0.0.0", port=8000, reload=True)