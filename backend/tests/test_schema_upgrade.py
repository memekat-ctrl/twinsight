"""Existing databases gain new nullable columns without losing data."""
from sqlalchemy import inspect, text

from app.core.database import init_db, make_engine


def test_new_nullable_columns_are_added_to_existing_tables(tmp_path):
    engine = make_engine(f"sqlite:///{tmp_path / 'old.db'}")
    with engine.begin() as conn:  # an older 'requirements' table without the new target columns
        conn.execute(text("CREATE TABLE requirements (id INTEGER PRIMARY KEY, snapshot_id INTEGER, code VARCHAR(40), "
                          "kind VARCHAR(20), description VARCHAR(500), source JSON, destination JSON, "
                          "protocol VARCHAR(40), ports JSON, expected VARCHAR(40), enforced_by JSON)"))
        conn.execute(text("INSERT INTO requirements (id, code, kind, description, expected) "
                          "VALUES (1, 'REQ-01', 'access', 'kept', 'allow')"))
    init_db(engine)
    columns = {c["name"] for c in inspect(engine).get_columns("requirements")}
    assert {"target_asset_id", "target_interface"} <= columns
    with engine.connect() as conn:
        assert conn.execute(text("SELECT description FROM requirements WHERE id = 1")).scalar() == "kept"
