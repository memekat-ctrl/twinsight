from sqlalchemy import JSON, ForeignKey, Integer, String
from sqlalchemy.orm import Mapped, mapped_column

from app.core.database import Base


class Asset(Base):
    """A device described in assets.json (table 'assets')."""

    __tablename__ = "assets"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("snapshots.id"), index=True)
    asset_key: Mapped[str] = mapped_column(String(100))
    name: Mapped[str] = mapped_column(String(100))
    batfish_name: Mapped[str] = mapped_column(String(100))
    type: Mapped[str] = mapped_column(String(50))  # endpoint / network device
    role: Mapped[str | None] = mapped_column(String(100), nullable=True)
    zone: Mapped[str | None] = mapped_column(String(100), nullable=True)
    importance: Mapped[str | None] = mapped_column(String(20), nullable=True)


class Requirement(Base):
    """What should happen (table 'requirements'): access, service and interface requirements."""

    __tablename__ = "requirements"

    id: Mapped[int] = mapped_column(Integer, primary_key=True)
    snapshot_id: Mapped[int] = mapped_column(ForeignKey("snapshots.id"), index=True)
    code: Mapped[str] = mapped_column(String(40))
    kind: Mapped[str] = mapped_column(String(20))  # access / service / interface
    description: Mapped[str] = mapped_column(String(500))
    source: Mapped[list | None] = mapped_column(JSON, nullable=True)
    destination: Mapped[list | None] = mapped_column(JSON, nullable=True)
    protocol: Mapped[str | None] = mapped_column(String(40), nullable=True)  # "TCP", "TCP,UDP" or "any"
    ports: Mapped[list | str | None] = mapped_column(JSON, nullable=True)  # list of ports or "any"
    expected: Mapped[str] = mapped_column(String(40))
    enforced_by: Mapped[list | None] = mapped_column(JSON, nullable=True)
    # Service and interface requirements. target_interface is the interface NAME until the
    # interfaces table exists (the master list plans target_interface_id).
    target_asset_id: Mapped[int | None] = mapped_column(ForeignKey("assets.id"), nullable=True)
    target_interface: Mapped[str | None] = mapped_column(String(100), nullable=True)
