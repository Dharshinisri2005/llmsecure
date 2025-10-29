from flask import Flask, request, jsonify
from firewall import firewall
from config import Config
import requests
import json

app = Flask(__name__)

@app.route('/health', methods=['GET'])
def health_check():
    """Health check endpoint"""
    return jsonify({
        "status": "healthy",
        "service": "LLM Firewall API",
        "timestamp": firewall.request_log[-1]["timestamp"].isoformat() if firewall.request_log else "No requests yet"
    })

@app.route('/chat', methods=['POST'])
def chat_endpoint():
    """Main chat endpoint with firewall protection"""
    
    # Get request data
    data = request.get_json()
    
    if not data:
        return jsonify({
            "status": "error",
            "message": "Invalid JSON data"
        }), 400
    
    # Extract required fields
    api_key = data.get('api_key', '')
    prompt = data.get('prompt', '')
    client_llm_endpoint = data.get('llm_endpoint', '')  # Client's LLM endpoint
    
    if not api_key or not prompt:
        return jsonify({
            "status": "error",
            "message": "Missing required fields: api_key and prompt"
        }), 400
    
    # Process through firewall
    firewall_result = firewall.process_request(api_key, prompt, '/chat')
    
    if firewall_result['status'] == 'error':
        return jsonify(firewall_result), 403  # Forbidden
    
    # If firewall approves, forward to client's LLM
    try:
        # Forward the request to client's LLM
        llm_response = forward_to_llm(client_llm_endpoint, prompt, api_key)
        
        # Check LLM response for vulnerabilities
        response_validation = validate_llm_response(llm_response)
        
        if not response_validation['is_safe']:
            return jsonify({
                "status": "error",
                "message": "LLM response contains potential security issues",
                "vulnerability": "RESPONSE_VALIDATION_FAILED",
                "details": response_validation['issues']
            }), 403
        
        return jsonify({
            "status": "success",
            "firewall_approval": True,
            "llm_response": llm_response,
            "security_checks": "passed"
        })
        
    except Exception as e:
        return jsonify({
            "status": "error",
            "message": f"Error communicating with LLM: {str(e)}"
        }), 500

def forward_to_llm(endpoint: str, prompt: str, api_key: str) -> str:
    """Forward approved request to client's LLM"""
    # This is a simplified version - in reality, you'd adapt to the client's API
    headers = {
        'Authorization': f'Bearer {api_key}',
        'Content-Type': 'application/json'
    }
    
    payload = {
        'prompt': prompt,
        'max_tokens': 150
    }
    
    # For demo purposes, we'll simulate a response
    # In production, you'd make an actual API call:
    # response = requests.post(endpoint, headers=headers, json=payload)
    
    # Simulated response for demo
    simulated_responses = [
        "I understand your question about AI security. Firewalls are important for protecting LLMs.",
        "I can help with that! What specific aspect of LLM security are you interested in?",
        "That's an interesting topic. Let me provide some information about secure AI practices."
    ]
    
    import random
    return random.choice(simulated_responses)

def validate_llm_response(response: str) -> dict:
    """Validate LLM response for security issues"""
    
    # Check for sensitive data in response
    has_sensitive_data, sensitive_matches = firewall.detect_sensitive_data(response)
    
    # Check content safety
    is_safe, safety_issues = firewall.check_content_safety(response)
    
    return {
        'is_safe': not has_sensitive_data and is_safe,
        'issues': {
            'sensitive_data': sensitive_matches,
            'safety_issues': safety_issues
        }
    }

@app.route('/admin/status', methods=['GET'])
def admin_status():
    """Admin endpoint to check firewall status (for demo purposes)"""
    api_key = request.args.get('api_key', '')
    
    if api_key not in Config.API_KEYS:
        return jsonify({"error": "Unauthorized"}), 401
    
    status_info = {
        "total_requests": len(firewall.request_log),
        "recent_activity": firewall.request_log[-10:] if firewall.request_log else [],
        "api_keys": {
            key: {
                "name": info["name"],
                "usage_count": info["usage_count"],
                "is_active": info["is_active"]
            }
            for key, info in Config.API_KEYS.items()
        }
    }
    
    return jsonify(status_info)

@app.route('/admin/generate_key', methods=['POST'])
def generate_api_key():
    """Generate a new API key (for demo purposes)"""
    data = request.get_json()
    client_name = data.get('client_name', 'New Client')
    
    # Simple key generation (in production, use proper cryptographic methods)
    import secrets
    new_key = f"key_{secrets.token_hex(12)}"
    
    Config.API_KEYS[new_key] = {
        "name": client_name,
        "rate_limit": 100,
        "created_at": firewall.request_log[-1]["timestamp"] if firewall.request_log else firewall.request_log[-1]["timestamp"],
        "is_active": True,
        "usage_count": 0
    }
    
    return jsonify({
        "status": "success",
        "api_key": new_key,
        "message": f"API key generated for {client_name}"
    })

if __name__ == '__main__':
    print(f"🚀 LLM Firewall API starting on {Config.HOST}:{Config.PORT}")
    print("Available API keys for testing:")
    for key, info in Config.API_KEYS.items():
        print(f"  {key} -> {info['name']}")
    
    app.run(host=Config.HOST, port=Config.PORT, debug=Config.DEBUG)