"""
Database models and connection management using SQLAlchemy
PostgreSQL for transaction history and user profiles
"""

import uuid
from datetime import datetime
from typing import AsyncGenerator

from sqlalchemy import Column, String, Float, DateTime, Boolean, Integer, Text, ForeignKey, Index
from sqlalchemy.dialects.postgresql import UUID, JSONB
from sqlalchemy.ext.asyncio import AsyncSession, create_async_engine, async_sessionmaker
from sqlalchemy.orm import DeclarativeBase, relationship

from config import settings


# ============== Database Engine ==============

engine = create_async_engine(
    settings.DATABASE_URL,
    echo=settings.DEBUG,
    pool_size=20,
    max_overflow=10,
    pool_pre_ping=True
)

AsyncSessionLocal = async_sessionmaker(
    engine,
    class_=AsyncSession,
    expire_on_commit=False
)


async def get_db() -> AsyncGenerator[AsyncSession, None]:
    """Dependency to get database session"""
    async with AsyncSessionLocal() as session:
        try:
            yield session
        finally:
            await session.close()


async def init_db():
    """Initialize database tables"""
    async with engine.begin() as conn:
        await conn.run_sync(Base.metadata.create_all)


async def close_db():
    """Close database connections"""
    await engine.dispose()


# ============== Base Model ==============

class Base(DeclarativeBase):
    """Base class for all models"""
    pass


# ============== User Profile ==============

class UserProfile(Base):
    """User profile and transaction behavior"""
    __tablename__ = "user_profiles"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(String(100), unique=True, nullable=False, index=True)
    phone_hash = Column(String(256), nullable=True)  # Hashed phone number
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)
    
    # Behavioral metrics (updated periodically)
    avg_transaction_amount = Column(Float, default=0.0)
    max_transaction_amount = Column(Float, default=0.0)
    total_transactions = Column(Integer, default=0)
    frequent_payees = Column(JSONB, default=list)  # List of frequent VPAs
    usual_transaction_hours = Column(JSONB, default=list)  # Typical hours
    trusted_devices = Column(JSONB, default=list)  # List of device fingerprints
    
    # Risk profile
    fraud_reports = Column(Integer, default=0)
    blocked_transactions = Column(Integer, default=0)
    risk_tier = Column(String(20), default="normal")  # low, normal, high
    
    # Relationships
    transactions = relationship("TransactionLog", back_populates="user")
    devices = relationship("DeviceLog", back_populates="user")


# ============== Transaction Log ==============

class TransactionLog(Base):
    """Transaction history for pattern analysis"""
    __tablename__ = "transaction_logs"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    transaction_id = Column(String(100), unique=True, nullable=False, index=True)
    user_id = Column(String(100), ForeignKey("user_profiles.user_id"), nullable=False)
    
    # Transaction details
    amount = Column(Float, nullable=False)
    payee_vpa = Column(String(256), nullable=False)
    payee_name = Column(String(256), nullable=True)
    transaction_type = Column(String(50), nullable=False)
    remarks = Column(Text, nullable=True)
    
    # Timestamps
    initiated_at = Column(DateTime, default=datetime.utcnow, index=True)
    completed_at = Column(DateTime, nullable=True)
    
    # Risk analysis results
    risk_score = Column(Float, nullable=False)
    decision = Column(String(20), nullable=False)  # approve, verify, block
    qr_score = Column(Float, nullable=True)
    ml_score = Column(Float, nullable=True)
    device_score = Column(Float, nullable=True)
    analysis_details = Column(JSONB, default=dict)
    
    # Status
    status = Column(String(20), default="pending")  # pending, success, failed, blocked
    is_fraudulent = Column(Boolean, default=False)  # Ground truth (for model training)
    
    # Device info at transaction time
    device_fingerprint = Column(String(256), nullable=True)
    ip_address = Column(String(50), nullable=True)
    
    # Relationships
    user = relationship("UserProfile", back_populates="transactions")
    
    # Indexes for fast querying
    __table_args__ = (
        Index('idx_user_time', 'user_id', 'initiated_at'),
        Index('idx_payee_time', 'payee_vpa', 'initiated_at'),
    )


# ============== Device Log ==============

class DeviceLog(Base):
    """Device registration and tracking"""
    __tablename__ = "device_logs"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    user_id = Column(String(100), ForeignKey("user_profiles.user_id"), nullable=False)
    
    # Device info
    device_id = Column(String(256), nullable=False, index=True)
    device_fingerprint = Column(String(256), nullable=False, index=True)
    device_model = Column(String(100), nullable=True)
    os_version = Column(String(50), nullable=True)
    
    # Trust status
    is_trusted = Column(Boolean, default=False)
    trust_score = Column(Float, default=0.5)
    first_seen = Column(DateTime, default=datetime.utcnow)
    last_seen = Column(DateTime, default=datetime.utcnow)
    transaction_count = Column(Integer, default=0)
    
    # Security flags
    is_rooted = Column(Boolean, default=False)
    is_emulator = Column(Boolean, default=False)
    suspicious_activity = Column(JSONB, default=list)
    
    # Relationships
    user = relationship("UserProfile", back_populates="devices")


# ============== Merchant Registry ==============

class MerchantRegistry(Base):
    """Verified merchant registry (blockchain-like verification)"""
    __tablename__ = "merchant_registry"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    vpa = Column(String(256), unique=True, nullable=False, index=True)
    merchant_name = Column(String(256), nullable=False)
    merchant_category = Column(String(100), nullable=True)
    
    # Verification
    is_verified = Column(Boolean, default=False)
    verification_hash = Column(String(512), nullable=True)  # Blockchain-like hash
    verified_at = Column(DateTime, nullable=True)
    
    # Trust metrics
    trust_score = Column(Float, default=0.5)
    total_transactions = Column(Integer, default=0)
    fraud_reports = Column(Integer, default=0)
    
    # Status
    is_blacklisted = Column(Boolean, default=False)
    blacklist_reason = Column(Text, nullable=True)
    
    created_at = Column(DateTime, default=datetime.utcnow)
    updated_at = Column(DateTime, default=datetime.utcnow, onupdate=datetime.utcnow)


# ============== Blacklist Entry ==============

class BlacklistEntry(Base):
    """Phishing and fraud blacklist"""
    __tablename__ = "blacklist"
    
    id = Column(UUID(as_uuid=True), primary_key=True, default=uuid.uuid4)
    entry_type = Column(String(50), nullable=False)  # vpa, domain, ip, device
    value = Column(String(512), nullable=False, index=True)
    reason = Column(Text, nullable=True)
    severity = Column(String(20), default="high")  # low, medium, high, critical
    
    # Metadata
    reported_by = Column(String(100), nullable=True)
    reported_at = Column(DateTime, default=datetime.utcnow)
    expires_at = Column(DateTime, nullable=True)
    is_active = Column(Boolean, default=True)
    
    __table_args__ = (
        Index('idx_type_value', 'entry_type', 'value'),
    )
