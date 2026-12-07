import os
from dotenv import load_dotenv
import requests
from urllib.parse import urlparse


load_dotenv("key.env") 
api_key = os.getenv("GOOGLE_API_KEY")

def check_redirects(url: str) -> dict:
    try:
        response = requests.get(url, allow_redirects=True, timeout=5)

        final_url = response.url

        original_domain = urlparse(url).netloc
        final_domain = urlparse(final_url).netloc

        if original_domain != final_domain:
            return {"is_redirect": True, "final_url": final_url}
        else:
            return {"is_redirect": False}

    except Exception as e:
        return {"is_rederict": False, "error": str(e)}


def check_url(url_to_check: str) -> dict:
    base_url = "https://safebrowsing.googleapis.com/v4/threatMatches:find"
    
    headers = {
        "Content-Type": "application/json",
        "X-Goog-Api-Key": api_key,
        "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
    }
    
    payload = {
        "client": {"clientId": "robot", "clientVersion": "1.5.2"},
        "threatInfo": {
            "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
            "platformTypes": ["WINDOWS", "LINUX"],
            "threatEntryTypes": ["URL"],
            "threatEntries": [{"url": url_to_check}] 
        }
    }
    
    response = requests.post(base_url, json=payload, headers=headers, timeout=10)
    
    if response.status_code != 200:
        return {"is_safe": False, "score": 0, "details": "Ошибка при запросе к Google API"}
        
    data = response.json()
    
    if not data:
        return {"is_safe": True, "score": 10, "details": "Угроз не найдено"}
    else:
        return {"is_safe": False, "score": 0, "details": data}

