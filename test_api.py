import os
from dotenv import load_dotenv
import requests

load_dotenv("/home/typki/python-learning/url_scanner/key.env")

api_key = os.getenv("GOOGLE_API_KEY")

base_url = "https://safebrowsing.googleapis.com/v4/threatMatches:find"


headers = {
    "Content-Type": "application/json",
    "X-Goog-Api-Key": api_key,
    "User-Agent": "Mozilla/5.0 (Windows NT 10.0; Win64; x64) AppleWebKit/537.36 (KHTML, like Gecko) Chrome/91.0.4472.124 Safari/537.36"
}

payloat = {
    "client": {
        "clientId": "robot",
        "clientVersion": "1.5.2"
    },
    "threatInfo": {
        "threatTypes": ["MALWARE", "SOCIAL_ENGINEERING"],
        "platformTypes": ["WINDOWS", "LINUX"],
        "threatEntryTypes": ["URL"],
        "threatEntries": [
            {"url": "https://ya.ru/"},
            {"url": "https://www.google.com/"},
            {"url": "http://testsafebrowsing.appspot.com/s/malware.html"},
        ]
    }
}

response = requests.post(base_url, json=payloat, headers=headers, timeout=10)

if response.status_code != 200:
    print(f"Ошибка", response.status_code)

print("Ответ", response.text)