from datetime import datetime, timezone
from sqlalchemy import Column, Integer, String, Text, DateTime
from mahadevosint.database.connection import Base

class SearchHistory(Base):
    __tablename__ = "search_history"

    id = Column(Integer, primary_key=True, index=True, autoincrement=True)
    module_name = Column(String(50), nullable=False, index=True)
    query_target = Column(String(255), nullable=False, index=True)
    timestamp = Column(DateTime, default=lambda: datetime.now(timezone.utc), nullable=False)
    status = Column(String(50), nullable=False, default="success")
    results_json = Column(Text, nullable=True)
    
    country_code = Column(String(10), nullable=True, index=True)
    domain_name = Column(String(255), nullable=True, index=True)

    def to_dict(self):
        return {
            "id": self.id,
            "module_name": self.module_name,
            "query_target": self.query_target,
            "timestamp": self.timestamp.isoformat() if self.timestamp else None,
            "status": self.status,
            "country_code": self.country_code,
            "domain_name": self.domain_name
        }
