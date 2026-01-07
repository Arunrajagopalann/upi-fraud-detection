"""
Configuration module for UPI Fraud Detection System
Load settings from environment variables
"""

import os
from functools import lru_cache
from pydantic_settings import BaseSettings


class Settings(BaseSettings):
    """Application settings loaded from environment variables"""
    
    # Application
    APP_NAME: str = "UPI Fraud Detection API"
    APP_VERSION: str = "1.0.0"
    DEBUG: bool = False
    
    # Database
    DATABASE_URL: str = "postgresql+asyncpg://postgres:postgres@localhost:5432/upi_fraud_db"
    
    # Redis
    REDIS_HOST: str = "localhost"
    REDIS_PORT: int = 6379
    REDIS_DB: int = 0
    REDIS_PASSWORD: str = ""
    
    # ML Model
    CATBOOST_MODEL_PATH: str = "catboost_model.cbm"
    
    # Risk Score Weights
    QR_SCORE_WEIGHT: float = 0.25
    ML_SCORE_WEIGHT: float = 0.50
    DEVICE_SCORE_WEIGHT: float = 0.25
    
    # Risk Thresholds
    APPROVE_THRESHOLD: float = 0.3
    VERIFY_THRESHOLD: float = 0.6
    
    # Latency Target (ms)
    TARGET_LATENCY_MS: int = 250
    
    class Config:
        env_file = ".env"
        case_sensitive = True


@lru_cache()
def get_settings() -> Settings:
    """Get cached settings instance"""
    return Settings()


settings = get_settings()
