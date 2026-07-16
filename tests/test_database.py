import unittest
from datetime import datetime, timezone
from mahadevosint.database.repository import HistoryRepository

class MockCollection:
    def __init__(self):
        self.docs = []

    def count_documents(self, filter_query=None):
        return len(self.docs)

    def insert_one(self, doc):
        self.docs.append(doc)

    def find(self, filter_query=None):
        class MockCursor:
            def __init__(self, data):
                self.data = data
            def sort(self, key, order=1):
                # Simple sort by timestamp if available
                try:
                    self.data = sorted(self.data, key=lambda x: x.get("timestamp", datetime.min), reverse=True)
                except Exception:
                    pass
                return self
            def skip(self, offset):
                self.data = self.data[offset:]
                return self
            def limit(self, limit_val):
                self.data = self.data[:limit_val]
                return self
            def __iter__(self):
                return iter(self.data)
        
        filtered = self.docs
        if filter_query:
            filtered = []
            for doc in self.docs:
                matches = True
                for k, v in filter_query.items():
                    if isinstance(v, dict) and "$regex" in v:
                        import re
                        pattern = v["$regex"]
                        if not re.search(pattern, doc.get(k, ""), re.IGNORECASE):
                            matches = False
                    elif doc.get(k) != v:
                        matches = False
                if matches:
                    filtered.append(doc)
                    
        return MockCursor(filtered)

    def find_one(self, filter_query):
        for doc in self.docs:
            matches = True
            for k, v in filter_query.items():
                if doc.get(k) != v:
                    matches = False
            if matches:
                return doc
        return None

    def delete_one(self, filter_query):
        class MockDeleteResult:
            def __init__(self, count):
                self.deleted_count = count
        
        for idx, doc in enumerate(self.docs):
            matches = True
            for k, v in filter_query.items():
                if doc.get(k) != v:
                    matches = False
            if matches:
                self.docs.pop(idx)
                return MockDeleteResult(1)
        return MockDeleteResult(0)

    def delete_many(self, filter_query):
        class MockDeleteResult:
            def __init__(self, count):
                self.deleted_count = count
        
        initial_count = len(self.docs)
        self.docs.clear()
        return MockDeleteResult(initial_count)

    def aggregate(self, pipeline):
        # Find match and group stages in pipeline
        match_stage = {}
        group_stage = {}
        for stage in pipeline:
            if "$match" in stage:
                match_stage = stage["$match"]
            if "$group" in stage:
                group_stage = stage["$group"]
                
        results = []
        if "_id" in group_stage:
            group_field = group_stage["_id"].replace("$", "")
            counts = {}
            for doc in self.docs:
                # Apply match filter if any
                if match_stage:
                    skip = False
                    for k, v in match_stage.items():
                        if isinstance(v, dict):
                            for op, op_val in v.items():
                                if op == "$ne" and (doc.get(k) == op_val or doc.get(k) is None):
                                    skip = True
                        elif doc.get(k) != v:
                            skip = True
                    if skip:
                        continue
                        
                val = doc.get(group_field)
                counts[val] = counts.get(val, 0) + 1
            for k, v in counts.items():
                results.append({"_id": k, "count": v})
                
        # Handle sort stage if present
        for stage in pipeline:
            if "$sort" in stage:
                results = sorted(results, key=lambda x: x.get("count", 0), reverse=True)
            if "$limit" in stage:
                results = results[:stage["$limit"]]
                
        return results

class MockDB:
    def __init__(self):
        self.collection = MockCollection()

    def __getitem__(self, name):
        return self.collection

class TestDatabaseModule(unittest.TestCase):
    def setUp(self):
        self.db = MockDB()
        self.repo = HistoryRepository(self.db)

    def test_add_and_get_record(self):
        res_data = {"test_key": "test_val"}
        record = self.repo.add_record(
            module_name="ip",
            query_target="8.8.8.8",
            results=res_data,
            status="success",
            country_code="US",
            domain_name="google.com"
        )
        self.assertIsNotNone(record.id)
        self.assertEqual(record.module_name, "ip")
        self.assertEqual(record.query_target, "8.8.8.8")
        
        history = self.repo.get_history(module_name="ip")
        self.assertEqual(len(history), 1)
        self.assertEqual(history[0].query_target, "8.8.8.8")

    def test_delete_record(self):
        record = self.repo.add_record("phone", "+14155552671", {}, "success")
        record_id = record.id
        
        self.assertIsNotNone(self.repo.get_record_by_id(record_id))
        
        success = self.repo.delete_record(record_id)
        self.assertTrue(success)
        self.assertIsNone(self.repo.get_record_by_id(record_id))

    def test_stats_calculations(self):
        self.repo.add_record("ip", "8.8.8.8", {}, "success", country_code="US", domain_name="dns.google")
        self.repo.add_record("ip", "1.1.1.1", {}, "success", country_code="US", domain_name="cloudflare.com")
        self.repo.add_record("domain", "google.com", {}, "success", country_code="US", domain_name="google.com")
        self.repo.add_record("phone", "+919999999999", {}, "success", country_code="IN")
        
        self.assertEqual(self.repo.get_total_searches(), 4)
        
        module_stats = self.repo.get_module_stats()
        self.assertEqual(module_stats.get("ip"), 2)
        self.assertEqual(module_stats.get("domain"), 1)
        self.assertEqual(module_stats.get("phone"), 1)
        
        top_countries = self.repo.get_top_countries()
        self.assertEqual(top_countries[0]["country_code"], "US")
        self.assertEqual(top_countries[0]["count"], 3)
        self.assertEqual(top_countries[1]["country_code"], "IN")
        self.assertEqual(top_countries[1]["count"], 1)
