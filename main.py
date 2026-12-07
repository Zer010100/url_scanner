from fastapi import FastAPI, Depends
from pydantic import BaseModel
from scanner import check_url, check_redirects
from database import get_db
import models
from models import ScanHistory 
from sqlalchemy.orm import Session
from database import engine, Base
from fastapi.middleware.cors import CORSMiddleware

models.Base.metadata.create_all(bind=engine)

app = FastAPI()

app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],
    allow_methods=["*"],
    allow_headers=["*"],
)

class ScanRequest(BaseModel):
    url: str

@app.get("/")
def read_root():
    return {"message": "Сервер сканнера работает!"}

@app.post("/scan")
def scan_url(request: ScanRequest, db: Session = Depends(get_db)):
    if not request.url:
        return {"error": "Ошибка, ссылка не указана!"}

    if not (request.url.startswith("http://") or request.url.startswith("https://")):
        return {"error": "Ошибка, ссылка не действительна!"}

    redirect_info = check_redirects(request.url)

    result = check_url(request.url)

    if redirect_info.get("is_redirect"):
        result ["warning"] = f"Ссылка перенаправляет на дургой домен: {redirect_info['final_url']}"

    search = db.query(ScanHistory).filter(ScanHistory.url == request.url).first()

    if search:
        return {"is_safe": search.is_safe, "score": search.score, "details": "Результат из кэша"}

    result = check_url(request.url)

    if "error" in result:
        return result

    new_scan = ScanHistory(
        url=request.url,
        is_safe=result.get("is_safe"),
        score=result.get("score"),
        details=str(result.get("details"))
    )
    db.add(new_scan)
    db.commit()

    return result
    


