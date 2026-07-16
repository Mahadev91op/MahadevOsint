import json
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from sqlalchemy.orm import Session
from sqlalchemy import func
from mahadevosint.database.models import SearchHistory

class HistoryRepository:
    def __init__(self, db: Session):
        self.db = db

    def add_record(
        self,
        module_name: str,
        query_target: str,
        results: Dict[str, Any],
        status: str = "success",
        country_code: Optional[str] = None,
        domain_name: Optional[str] = None
    ) -> SearchHistory:
        record = SearchHistory(
            module_name=module_name,
            query_target=query_target,
            results_json=json.dumps(results) if results else None,
            status=status,
            country_code=country_code,
            domain_name=domain_name,
            timestamp=datetime.now(timezone.utc)
        )
        self.db.add(record)
        self.db.commit()
        self.db.refresh(record)
        return record

    def get_history(
        self,
        module_name: Optional[str] = None,
        query_target: Optional[str] = None,
        limit: int = 50,
        offset: int = 0
    ) -> List[SearchHistory]:
        query = self.db.query(SearchHistory)
        
        if module_name:
            query = query.filter(SearchHistory.module_name == module_name)
        if query_target:
            query = query.filter(SearchHistory.query_target.contains(query_target))
            
        return query.order_by(SearchHistory.timestamp.desc()).limit(limit).offset(offset).all()

    def get_record_by_id(self, record_id: int) -> Optional[SearchHistory]:
        return self.db.query(SearchHistory).filter(SearchHistory.id == record_id).first()

    def delete_record(self, record_id: int) -> bool:
        record = self.get_record_by_id(record_id)
        if record:
            self.db.delete(record)
            self.db.commit()
            return True
        return False

    def clear_all_history(self) -> int:
        deleted_count = self.db.query(SearchHistory).delete()
        self.db.commit()
        return deleted_count

    def get_total_searches(self) -> int:
        return self.db.query(func.count(SearchHistory.id)).scalar() or 0

    def get_module_stats(self) -> Dict[str, int]:
        results = (
            self.db.query(SearchHistory.module_name, func.count(SearchHistory.id))
            .group_by(SearchHistory.module_name)
            .all()
        )
        return {module_name: count for module_name, count in results}

    def get_top_countries(self, limit: int = 5) -> List[Dict[str, Any]]:
        results = (
            self.db.query(SearchHistory.country_code, func.count(SearchHistory.id))
            .filter(SearchHistory.country_code.isnot(None))
            .filter(SearchHistory.country_code != "")
            .group_by(SearchHistory.country_code)
            .order_by(func.count(SearchHistory.id).desc())
            .limit(limit)
            .all()
        )
        return [{"country_code": r[0], "count": r[1]} for r in results]

    def get_top_domains(self, limit: int = 5) -> List[Dict[str, Any]]:
        results = (
            self.db.query(SearchHistory.domain_name, func.count(SearchHistory.id))
            .filter(SearchHistory.domain_name.isnot(None))
            .filter(SearchHistory.domain_name != "")
            .group_by(SearchHistory.domain_name)
            .order_by(func.count(SearchHistory.id).desc())
            .limit(limit)
            .all()
        )
        return [{"domain_name": r[0], "count": r[1]} for r in results]
