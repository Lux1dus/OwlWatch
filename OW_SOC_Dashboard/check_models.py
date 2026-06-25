import requests
import json

# Điền API Key vào đây
GEMINI_API_KEY = "[API_KEY]"
LIST_MODELS_URL = f"https://generativelanguage.googleapis.com/v1beta/models?key={GEMINI_API_KEY}"

try:
    response = requests.get(LIST_MODELS_URL)
    models_data = response.json()
    
    print(f"{'Model ID':<40} | {'Description'}")
    print("-" * 80)
    
    for model in models_data.get('models', []):
        # Lọc ra các mô hình hỗ trợ sinh nội dung văn bản (generateContent)
        if 'generateContent' in model.get('supportedGenerationMethods', []):
            model_name = model.get('name').replace('models/', '')
            description = model.get('description', '')
            print(f"{model_name:<40} | {description[:50]}...")
            
except Exception as e:
    print(f"Error: {e}")