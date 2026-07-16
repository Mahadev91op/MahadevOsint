import unittest
from sqlalchemy import create_engine
from sqlalchemy.orm import sessionmaker
from mahadevosint.database.connection import Base
from mahadevosint.database.repository import HistoryRepository

class TestDatabaseModule(unittest.TestCase):
    def setUp(self):
        self.engine = create_engine("sqlite:///:memory:")
        Base.metadata.create_all(bind=self.engine)
        self.Session = sessionmaker(bind=self.engine)
        self.session = self.Session()
        self.repo = HistoryRepository(self.session)

    def tearDown(self):
        self.session.close()
        Base.metadata.drop_all(bind=self.engine)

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
