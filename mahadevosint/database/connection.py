import pymongo
from mahadevosint.config.settings import settings

client = None
db = None

class MongoSession:
    def __init__(self, database):
        self.database = database
    def __getitem__(self, name):
        return self.database[name]
    def __getattr__(self, name):
        return getattr(self.database, name)
    def close(self):
        # Session close is a no-op for pymongo client shared instance
        pass

def get_mongo_client():
    global client, db
    if not client:
        # Establish connection client instance
        client = pymongo.MongoClient(settings.mongo_uri)
        db = client["mahadevosint"]
    return db

def SessionLocal():
    return MongoSession(get_mongo_client())

def init_db():
    database = get_mongo_client()
    # Create optimized indexing constraints
    database.search_history.create_index("id", unique=True)
    database.search_history.create_index("module_name")
    database.search_history.create_index("query_target")
    database.search_history.create_index("country_code")
    database.search_history.create_index("domain_name")

def get_db():
    return SessionLocal()
