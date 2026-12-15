from collections.abc import Iterator
from pathlib import Path

from sqlalchemy import Engine, create_engine, event, inspect
from sqlalchemy.orm import DeclarativeBase, Session, sessionmaker
from sqlalchemy.schema import CreateColumn

from .config import get_settings


class Base(DeclarativeBase):
    pass


def _make_engine(url: str):
    kwargs = {}
    if url.startswith("sqlite"):
        kwargs["connect_args"] = {"check_same_thread": False}
        path = url.split("///", 1)[-1]
        if path and path != ":memory:":
            Path(path).parent.mkdir(parents=True, exist_ok=True)
    engine = create_engine(url, pool_pre_ping=True, **kwargs)
    if url.startswith("sqlite"):
        @event.listens_for(engine, "connect")
        def _fk_on(dbapi_conn, _):  # pragma: no cover - sqlite only
            cur = dbapi_conn.cursor()
            cur.execute("PRAGMA foreign_keys=ON")
            cur.execute("PRAGMA journal_mode=WAL")
            cur.execute("PRAGMA secure_delete=ON")  # rahasia yang dihapus tidak tertinggal di file atau cadangan
            cur.close()
    return engine


engine = _make_engine(get_settings().database_url)
SessionLocal = sessionmaker(bind=engine, autoflush=False, expire_on_commit=False)


def init_db(target: Engine | None = None) -> None:
    from . import models  # noqa: F401  (register tables)

    Base.metadata.create_all(target or engine)
    _add_missing_columns(target or engine)


def _add_missing_columns(engine: Engine) -> None:
    """Database dari versi lama: tambahkan kolom baru. Hanya untuk kolom yang punya server_default atau boleh NULL."""
    with engine.begin() as conn:
        for table in ("routes", "nodes"):
            have = {c["name"] for c in inspect(conn).get_columns(table)}
            for col in Base.metadata.tables[table].columns:
                if col.name not in have and (col.server_default is not None or col.nullable):
                    ddl = CreateColumn(col).compile(dialect=engine.dialect)
                    conn.exec_driver_sql(f"ALTER TABLE {table} ADD COLUMN {ddl}")


def get_db() -> Iterator[Session]:
    """Sesi database untuk satu request.

    Dependency dan endpoint berjalan di thread yang bisa berbeda. Koneksi yang masih dipegang saat berpindah bisa
    menghabiskan pool sementara semua thread menunggu koneksi, dan server berhenti menjawab. Karena itu panggil
    db.commit() sebelum dependency selesai, dan sebelum endpoint yang punya response_model mengembalikan hasil.
    """
    db = SessionLocal()
    try:
        yield db
    finally:
        db.close()
