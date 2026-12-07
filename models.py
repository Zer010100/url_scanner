from sqlalchemy import Column, Integer, String, Boolean
from database import Base
import datetime

class ScanHistory(Base):
    __tablename__ = "scan_history"
    
    id = Column(Integer, primary_key=True, index=True)
    url = Column(String, index=True)
    is_safe = Column(Boolean)
    details = Column(String)
    timestamp = Column(String, default=str(datetime.datetime.now()))
    score=Column(Integer, default=0)