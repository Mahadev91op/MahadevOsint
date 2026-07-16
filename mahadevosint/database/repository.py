import json
from datetime import datetime, timezone
from typing import List, Dict, Any, Optional
from mahadevosint.database.models import SearchHistory

class HistoryRepository:
    def __init__(self, db):
        self.db = db
        self.collection = db["search_history"]

    def add_record(
        self,
        module_name: str,
        query_target: str,
        results: Dict[str, Any],
        status: str = "success",
        country_code: Optional[str] = None,
        domain_name: Optional[str] = None
    ) -> SearchHistory:
        # Generate sequential auto-incrementing ID
        next_id = self.collection.count_documents({}) + 1
        
        doc = {
            "id": next_id,
            "module_name": module_name,
            "query_target": query_target,
            "results_json": json.dumps(results) if results else None,
            "status": status,
            "country_code": country_code,
            "domain_name": domain_name,
            "timestamp": datetime.now(timezone.utc)
        }
        self.collection.insert_one(doc)
        return SearchHistory(doc)

    def get_history(
        self,
        module_name: Optional[str] = None,
        query_target: Optional[str] = None,
        limit: int = 50,
        offset: int = 0
    ) -> List[SearchHistory]:
        query = {}
        if module_name:
            query["module_name"] = module_name
        if query_target:
            query["query_target"] = {"$regex": query_target, "$options": "i"}
            
        cursor = self.collection.find(query).sort("timestamp", -1).skip(offset).limit(limit)
        return [SearchHistory(doc) for doc in cursor]

    def get_record_by_id(self, record_id: int) -> Optional[SearchHistory]:
        doc = self.collection.find_one({"id": record_id})
        return SearchHistory(doc) if doc else None

    def delete_record(self, record_id: int) -> bool:
        res = self.collection.delete_one({"id": record_id})
        return res.deleted_count > 0

    def clear_all_history(self) -> int:
        res = self.collection.delete_many({})
        return res.deleted_count

    def get_total_searches(self) -> int:
        return self.collection.count_documents({})

    def get_module_stats(self) -> Dict[str, int]:
        pipeline = [
            {"$group": {"_id": "$module_name", "count": {"$sum": 1}}}
        ]
        cursor = self.collection.aggregate(pipeline)
        return {doc["_id"]: doc["count"] for doc in cursor if doc["_id"]}

    def get_top_countries(self, limit: int = 5) -> List[Dict[str, Any]]:
        pipeline = [
            {"$match": {"country_code": {"$ne": None, "$ne": ""}}},
            {"$group": {"_id": "$country_code", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
            {"$limit": limit}
        ]
        cursor = self.collection.aggregate(pipeline)
        return [{"country_code": doc["_id"], "count": doc["count"]} for doc in cursor]

    def get_top_domains(self, limit: int = 5) -> List[Dict[str, Any]]:
        pipeline = [
            {"$match": {"domain_name": {"$ne": None, "$ne": ""}}},
            {"$group": {"_id": "$domain_name", "count": {"$sum": 1}}},
            {"$sort": {"count": -1}},
            {"$limit": limit}
        ]
        cursor = self.collection.aggregate(pipeline)
        return [{"domain_name": doc["_id"], "count": doc["count"]} for doc in cursor]
