from datetime import datetime, timezone
from sqlalchemy import DateTime, Float, ForeignKey, Index, Integer, JSON, String, Text
from sqlalchemy.orm import Mapped, mapped_column, relationship
from app.database.base import Base


class Scan(Base):
    __tablename__ = "scans"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    scan_type: Mapped[str] = mapped_column(String(24), index=True, nullable=False)  # url, ip, file
    input_value: Mapped[str] = mapped_column(String(2048), nullable=False)
    risk_score: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    severity: Mapped[str] = mapped_column(String(24), index=True, default="low", nullable=False)
    result: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), index=True, nullable=False
    )

    user = relationship("User", back_populates="scans")
    indicators = relationship("Indicator", back_populates="scan", cascade="all, delete-orphan")
    intelligence_sources = relationship("IntelligenceSource", back_populates="scan", cascade="all, delete-orphan")
    reports = relationship("Report", back_populates="scan", cascade="all, delete-orphan")
    mitre_mappings = relationship("MITRETechniqueMapping", back_populates="scan", cascade="all, delete-orphan")

    __table_args__ = (Index("ix_scans_user_created", "user_id", "created_at"),)


class Indicator(Base):
    __tablename__ = "indicators"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False)
    indicator_type: Mapped[str] = mapped_column(String(64), index=True, nullable=False)
    indicator_value: Mapped[str] = mapped_column(String(512), nullable=False)
    severity: Mapped[str] = mapped_column(String(24), nullable=False)
    explanation: Mapped[str] = mapped_column(Text, nullable=False)
    score_contribution: Mapped[int] = mapped_column(Integer, default=0, nullable=False)
    evidence_quality: Mapped[str] = mapped_column(String(32), default="heuristic", nullable=False)
    detection_method: Mapped[str] = mapped_column(String(64), default="rule_engine", nullable=False)
    confidence: Mapped[str] = mapped_column(String(24), default="medium", nullable=False)
    recommended_action: Mapped[str] = mapped_column(Text, default="", nullable=False)

    scan = relationship("Scan", back_populates="indicators")


class IntelligenceSource(Base):
    __tablename__ = "intelligence_sources"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False)
    provider: Mapped[str] = mapped_column(String(64), nullable=False)
    status: Mapped[str] = mapped_column(String(32), nullable=False)  # queried, unavailable, rate_limited, error, cached
    lookup_timestamp: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )
    verification_status: Mapped[str] = mapped_column(String(32), default="unverified", nullable=False)
    response_summary: Mapped[dict] = mapped_column(JSON, default=dict, nullable=False)

    scan = relationship("Scan", back_populates="intelligence_sources")


class Report(Base):
    __tablename__ = "reports"

    id: Mapped[int] = mapped_column(Integer, primary_key=True, index=True)
    user_id: Mapped[int] = mapped_column(ForeignKey("users.id", ondelete="CASCADE"), index=True, nullable=False)
    scan_id: Mapped[int] = mapped_column(ForeignKey("scans.id", ondelete="CASCADE"), index=True, nullable=False)
    report_format: Mapped[str] = mapped_column(String(16), default="pdf", nullable=False)
    report_path: Mapped[str] = mapped_column(String(512), nullable=False)
    created_at: Mapped[datetime] = mapped_column(
        DateTime(timezone=True), default=lambda: datetime.now(timezone.utc), nullable=False
    )

    user = relationship("User", back_populates="reports")
    scan = relationship("Scan", back_populates="reports")
