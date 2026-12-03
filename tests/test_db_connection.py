from contextlib import closing
from sqlalchemy import text
from app.database import get_db


def test_database_connection():
    with closing(get_db()) as db_gen:
        db = next(db_gen)

        result = db.execute(text("SELECT 1")).scalar_one()

        assert result == 1