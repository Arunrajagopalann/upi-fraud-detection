"""
Pydantic models for request/response validation
"""

from datetime import datetime
from typing import Optional, Dict, Any, List
from pydantic import BaseModel, Field
from enum import Enum


# ============== Enums ==============

class RiskDecision(str, Enum):
    APPROVE = "approve"
    VERIFY = "verify"
    BLOCK = "block"


class TransactionType(str, Enum):
    P2P = "p2p"
    P2M = "p2m"
    BILL_PAYMENT = "bill_payment"
    RECHARGE = "recharge"


# ============== Request Models ==============

class DeviceInfo(BaseModel):
    """Device information for security analysis"""
    device_id: str = Field(..., description="Unique device identifier")
    device_model: str = Field(..., description="Device model name")
    os_version: str = Field(..., description="Operating system version")
    app_version: str = Field(..., description="UPI app version")
    is_emulator: bool = Field(default=False, description="Whether running on emulator")
    ip_address: str = Field(..., description="Client IP address")
    network_type: str = Field(..., description="wifi/mobile/vpn")
    latitude: Optional[float] = Field(default=None, description="GPS latitude")
    longitude: Optional[float] = Field(default=None, description="GPS longitude")
    device_fingerprint: str = Field(..., description="Device fingerprint hash")


class QRData(BaseModel):
    """QR code data for validation"""
    raw_data: str = Field(..., description="Raw QR code data")
    image_base64: Optional[str] = Field(default=None, description="QR image in base64 for tampering check")
    scan_timestamp: datetime = Field(default_factory=datetime.utcnow)


class TransactionRequest(BaseModel):
    """Main transaction analysis request"""
    transaction_id: str = Field(..., description="Unique transaction ID")
    user_id: str = Field(..., description="User/sender ID")
    amount: float = Field(..., gt=0, description="Transaction amount in INR")
    payee_vpa: str = Field(..., description="Payee UPI VPA (e.g., merchant@upi)")
    payee_name: Optional[str] = Field(default=None, description="Payee display name")
    transaction_type: TransactionType = Field(default=TransactionType.P2M)
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    qr_data: Optional[QRData] = Field(default=None, description="QR code data if scanned")
    device_info: DeviceInfo = Field(..., description="Device security information")
    remarks: Optional[str] = Field(default=None, description="Transaction remarks/note")
    
    class Config:
        json_schema_extra = {
            "example": {
                "transaction_id": "TXN123456789",
                "user_id": "USER001",
                "amount": 5000.00,
                "payee_vpa": "merchant@oksbi",
                "payee_name": "ABC Store",
                "transaction_type": "p2m",
                "qr_data": {
                    "raw_data": "upi://pay?pa=merchant@oksbi&pn=ABC%20Store&am=5000",
                    "image_base64": None
                },
                "device_info": {
                    "device_id": "DEV123",
                    "device_model": "Samsung Galaxy S21",
                    "os_version": "Android 13",
                    "app_version": "5.2.1",
                    "is_emulator": False,
                    "ip_address": "192.168.1.100",
                    "network_type": "wifi",
                    "device_fingerprint": "abc123hash"
                }
            }
        }


# ============== Response Models ==============

class LayerScore(BaseModel):
    """Individual layer analysis score"""
    score: float = Field(..., ge=0, le=1, description="Risk score (0-1)")
    confidence: float = Field(..., ge=0, le=1, description="Confidence level")
    flags: List[str] = Field(default_factory=list, description="Risk flags identified")
    details: Dict[str, Any] = Field(default_factory=dict, description="Additional details")


class AnalysisDetails(BaseModel):
    """Detailed breakdown of analysis"""
    qr_validation: LayerScore
    pattern_analysis: LayerScore
    device_security: LayerScore
    processing_time_ms: float = Field(..., description="Total processing time in milliseconds")


class TransactionResponse(BaseModel):
    """Transaction analysis response"""
    transaction_id: str
    risk_score: float = Field(..., ge=0, le=1, description="Final weighted risk score")
    decision: RiskDecision = Field(..., description="Risk decision")
    details: AnalysisDetails
    recommendations: List[str] = Field(default_factory=list, description="Suggested actions")
    timestamp: datetime = Field(default_factory=datetime.utcnow)
    
    class Config:
        json_schema_extra = {
            "example": {
                "transaction_id": "TXN123456789",
                "risk_score": 0.25,
                "decision": "approve",
                "details": {
                    "qr_validation": {
                        "score": 0.1,
                        "confidence": 0.95,
                        "flags": [],
                        "details": {"merchant_verified": True}
                    },
                    "pattern_analysis": {
                        "score": 0.3,
                        "confidence": 0.88,
                        "flags": ["unusual_time"],
                        "details": {"amount_deviation": 1.2}
                    },
                    "device_security": {
                        "score": 0.2,
                        "confidence": 0.92,
                        "flags": [],
                        "details": {"fingerprint_match": True}
                    }
                },
                "recommendations": []
            }
        }


class HealthResponse(BaseModel):
    """Health check response"""
    status: str = "healthy"
    version: str
    database: str = "connected"
    redis: str = "connected"
    ml_model: str = "loaded"
    timestamp: datetime = Field(default_factory=datetime.utcnow)


class ErrorResponse(BaseModel):
    """Error response model"""
    error: str
    detail: str
    timestamp: datetime = Field(default_factory=datetime.utcnow)
