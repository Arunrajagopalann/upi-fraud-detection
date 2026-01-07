"""
UPI Fraud Detection API
Main FastAPI Application

Features:
- Real-time fraud detection with <250ms latency target
- Three parallel analysis layers (QR, ML Pattern, Device Security)
- PostgreSQL for transaction history
- Redis for caching
- Async/await for parallelism
"""

import asyncio
import logging
import time
from contextlib import asynccontextmanager
from datetime import datetime
from typing import Optional

from fastapi import FastAPI, HTTPException, Depends, BackgroundTasks
from fastapi.middleware.cors import CORSMiddleware
from fastapi.responses import JSONResponse
from sqlalchemy.ext.asyncio import AsyncSession
from sqlalchemy import select

from config import settings
from models import (
    TransactionRequest,
    TransactionResponse,
    HealthResponse,
    ErrorResponse,
    RiskDecision,
    AnalysisDetails,
    LayerScore,
)
from database import get_db, init_db, close_db, TransactionLog, UserProfile
from redis_client import redis_client
from layers import (
    qr_validation_layer,
    pattern_detection_layer,
    device_security_layer,
)

# ============== Logging Configuration ==============

logging.basicConfig(
    level=logging.INFO,
    format="%(asctime)s - %(name)s - %(levelname)s - %(message)s",
    handlers=[
        logging.StreamHandler(),
        logging.FileHandler("fraud_detection.log")
    ]
)
logger = logging.getLogger(__name__)


# ============== Application Lifespan ==============

@asynccontextmanager
async def lifespan(app: FastAPI):
    """Manage application startup and shutdown"""
    logger.info("Starting UPI Fraud Detection API...")
    
    # Initialize database
    try:
        await init_db()
        logger.info("Database initialized")
    except Exception as e:
        logger.error(f"Database initialization failed: {e}")
    
    # Initialize Redis
    try:
        await redis_client.connect()
        logger.info("Redis connected")
    except Exception as e:
        logger.warning(f"Redis connection failed: {e}")
    
    # Load ML model is done in layer initialization
    logger.info("ML model loaded")
    
    logger.info(f"API started - Target latency: {settings.TARGET_LATENCY_MS}ms")
    
    yield
    
    # Cleanup
    logger.info("Shutting down...")
    await redis_client.disconnect()
    await close_db()


# ============== FastAPI Application ==============

app = FastAPI(
    title=settings.APP_NAME,
    version=settings.APP_VERSION,
    description="Real-time UPI fraud detection system with ML-powered risk scoring",
    lifespan=lifespan,
    docs_url="/docs",
    redoc_url="/redoc",
)

# CORS Middleware
app.add_middleware(
    CORSMiddleware,
    allow_origins=["*"],  # Configure appropriately for production
    allow_credentials=True,
    allow_methods=["*"],
    allow_headers=["*"],
)


# ============== Error Handlers ==============

@app.exception_handler(Exception)
async def global_exception_handler(request, exc):
    logger.error(f"Unhandled exception: {exc}", exc_info=True)
    return JSONResponse(
        status_code=500,
        content=ErrorResponse(
            error="Internal Server Error",
            detail=str(exc)
        ).model_dump()
    )


# ============== Helper Functions ==============

def calculate_final_risk(
    qr_score: float,
    ml_score: float,
    device_score: float
) -> float:
    """
    Calculate weighted final risk score
    Weights: QR=0.25, ML=0.50, Device=0.25
    """
    return (
        settings.QR_SCORE_WEIGHT * qr_score +
        settings.ML_SCORE_WEIGHT * ml_score +
        settings.DEVICE_SCORE_WEIGHT * device_score
    )


def get_risk_decision(risk_score: float) -> RiskDecision:
    """
    Determine risk decision based on thresholds
    0-0.3: approve, 0.3-0.6: verify, 0.6-1.0: block
    """
    if risk_score < settings.APPROVE_THRESHOLD:
        return RiskDecision.APPROVE
    elif risk_score < settings.VERIFY_THRESHOLD:
        return RiskDecision.VERIFY
    else:
        return RiskDecision.BLOCK


def get_recommendations(
    decision: RiskDecision,
    qr_result: LayerScore,
    ml_result: LayerScore,
    device_result: LayerScore
) -> list:
    """Generate actionable recommendations based on analysis"""
    recommendations = []
    
    if decision == RiskDecision.BLOCK:
        recommendations.append("Transaction blocked due to high fraud risk")
        if "blacklisted_vpa" in qr_result.flags:
            recommendations.append("Payee VPA is on fraud blacklist")
        if "emulator_flagged" in device_result.flags:
            recommendations.append("Transaction attempted from emulator/virtual device")
    
    elif decision == RiskDecision.VERIFY:
        recommendations.append("Additional verification recommended")
        if "new_merchant" in ml_result.flags:
            recommendations.append("Verify merchant identity before proceeding")
        if "unfamiliar_device" in ml_result.flags:
            recommendations.append("Confirm device ownership via OTP")
        if "amount_deviation_high" in ml_result.flags:
            recommendations.append("Confirm unusually high transaction amount")
    
    else:  # APPROVE
        if qr_result.flags or ml_result.flags or device_result.flags:
            recommendations.append("Transaction approved with minor flags noted")
    
    return recommendations


async def get_user_history(
    db: AsyncSession,
    user_id: str
) -> Optional[dict]:
    """Fetch user transaction history for ML features"""
    try:
        result = await db.execute(
            select(UserProfile).where(UserProfile.user_id == user_id)
        )
        user = result.scalar_one_or_none()
        
        if user:
            return {
                "avg_amount": user.avg_transaction_amount,
                "max_amount": user.max_transaction_amount,
                "total_transactions": user.total_transactions,
                "frequent_payees": user.frequent_payees or [],
                "usual_hours": user.usual_transaction_hours or [],
                "trusted_devices": user.trusted_devices or [],
            }
        return None
    except Exception as e:
        logger.error(f"Error fetching user history: {e}")
        return None


async def log_transaction(
    db: AsyncSession,
    transaction: TransactionRequest,
    response: TransactionResponse
):
    """Log transaction to database for historical analysis"""
    try:
        log = TransactionLog(
            transaction_id=transaction.transaction_id,
            user_id=transaction.user_id,
            amount=transaction.amount,
            payee_vpa=transaction.payee_vpa,
            payee_name=transaction.payee_name,
            transaction_type=transaction.transaction_type.value,
            remarks=transaction.remarks,
            risk_score=response.risk_score,
            decision=response.decision.value,
            qr_score=response.details.qr_validation.score,
            ml_score=response.details.pattern_analysis.score,
            device_score=response.details.device_security.score,
            analysis_details=response.details.model_dump(),
            device_fingerprint=transaction.device_info.device_fingerprint,
            ip_address=transaction.device_info.ip_address,
            status="pending" if response.decision != RiskDecision.BLOCK else "blocked"
        )
        db.add(log)
        await db.commit()
        logger.info(f"Transaction logged: {transaction.transaction_id}")
    except Exception as e:
        logger.error(f"Failed to log transaction: {e}")
        await db.rollback()


# ============== API Endpoints ==============

@app.get("/health", response_model=HealthResponse, tags=["Health"])
async def health_check():
    """
    Health check endpoint
    Returns system health status including database, Redis, and ML model status
    """
    # Check database
    db_status = "connected"
    try:
        async for session in get_db():
            await session.execute(select(1))
            break
    except Exception:
        db_status = "disconnected"
    
    # Check Redis
    redis_status = "connected" if await redis_client.health_check() else "disconnected"
    
    # Check ML model
    ml_status = "loaded" if pattern_detection_layer.model else "mock_mode"
    
    return HealthResponse(
        status="healthy" if db_status == "connected" else "degraded",
        version=settings.APP_VERSION,
        database=db_status,
        redis=redis_status,
        ml_model=ml_status,
    )


@app.post(
    "/analyze_transaction",
    response_model=TransactionResponse,
    tags=["Fraud Detection"],
    responses={
        200: {"description": "Transaction analyzed successfully"},
        400: {"model": ErrorResponse, "description": "Invalid request"},
        500: {"model": ErrorResponse, "description": "Internal server error"},
    }
)
async def analyze_transaction(
    transaction: TransactionRequest,
    background_tasks: BackgroundTasks,
    db: AsyncSession = Depends(get_db)
):
    """
    Analyze a UPI transaction for fraud risk
    
    Performs parallel analysis across three layers:
    - **Layer 1**: QR/Link validation (phishing, tampering, merchant verification)
    - **Layer 2**: ML pattern detection (amount anomaly, velocity, behavior)
    - **Layer 3**: Device security (root detection, VPN, fingerprint)
    
    Returns weighted risk score and decision (approve/verify/block)
    
    Target latency: <250ms
    """
    start_time = time.perf_counter()
    logger.info(f"Analyzing transaction: {transaction.transaction_id}")
    
    try:
        # Fetch user history for ML features
        user_history = await get_user_history(db, transaction.user_id)
        
        # Run all three layers in parallel using asyncio.gather
        qr_result, ml_result, device_result = await asyncio.gather(
            qr_validation_layer.analyze(
                qr_data=transaction.qr_data,
                payee_vpa=transaction.payee_vpa,
                amount=transaction.amount
            ),
            pattern_detection_layer.analyze(
                transaction=transaction,
                user_history=user_history
            ),
            device_security_layer.analyze(
                device_info=transaction.device_info,
                user_id=transaction.user_id
            ),
            return_exceptions=True
        )
        
        # Handle any exceptions from parallel tasks
        if isinstance(qr_result, Exception):
            logger.error(f"QR validation failed: {qr_result}")
            qr_result = LayerScore(score=0.5, confidence=0.3, flags=["layer_error"], details={})
        
        if isinstance(ml_result, Exception):
            logger.error(f"ML pattern detection failed: {ml_result}")
            ml_result = LayerScore(score=0.5, confidence=0.3, flags=["layer_error"], details={})
        
        if isinstance(device_result, Exception):
            logger.error(f"Device security check failed: {device_result}")
            device_result = LayerScore(score=0.5, confidence=0.3, flags=["layer_error"], details={})
        
        # Calculate processing time
        processing_time = (time.perf_counter() - start_time) * 1000  # Convert to ms
        
        # Calculate final weighted risk score
        final_risk = calculate_final_risk(
            qr_result.score,
            ml_result.score,
            device_result.score
        )
        
        # Determine decision
        decision = get_risk_decision(final_risk)
        
        # Generate recommendations
        recommendations = get_recommendations(decision, qr_result, ml_result, device_result)
        
        # Build response
        response = TransactionResponse(
            transaction_id=transaction.transaction_id,
            risk_score=round(final_risk, 4),
            decision=decision,
            details=AnalysisDetails(
                qr_validation=qr_result,
                pattern_analysis=ml_result,
                device_security=device_result,
                processing_time_ms=round(processing_time, 2)
            ),
            recommendations=recommendations,
        )
        
        # Log transaction in background
        background_tasks.add_task(log_transaction, db, transaction, response)
        
        # Update velocity tracking in background
        background_tasks.add_task(
            redis_client.update_transaction_velocity,
            transaction.user_id,
            transaction.amount,
            transaction.timestamp.isoformat()
        )
        
        # Log latency warning if exceeded target
        if processing_time > settings.TARGET_LATENCY_MS:
            logger.warning(
                f"Latency exceeded target: {processing_time:.2f}ms > {settings.TARGET_LATENCY_MS}ms"
            )
        
        logger.info(
            f"Transaction {transaction.transaction_id}: "
            f"risk={final_risk:.4f}, decision={decision.value}, "
            f"latency={processing_time:.2f}ms"
        )
        
        return response
        
    except Exception as e:
        logger.error(f"Transaction analysis failed: {e}", exc_info=True)
        raise HTTPException(
            status_code=500,
            detail=f"Failed to analyze transaction: {str(e)}"
        )


@app.get("/stats", tags=["Analytics"])
async def get_stats(db: AsyncSession = Depends(get_db)):
    """Get fraud detection statistics"""
    try:
        # Count transactions by decision
        total_result = await db.execute(
            select(TransactionLog).limit(1000)
        )
        transactions = total_result.scalars().all()
        
        stats = {
            "total_transactions": len(transactions),
            "approved": sum(1 for t in transactions if t.decision == "approve"),
            "verified": sum(1 for t in transactions if t.decision == "verify"),
            "blocked": sum(1 for t in transactions if t.decision == "block"),
            "avg_risk_score": sum(t.risk_score for t in transactions) / len(transactions) if transactions else 0,
        }
        
        return stats
    except Exception as e:
        logger.error(f"Failed to get stats: {e}")
        return {"error": str(e)}


# ============== Run Server ==============

if __name__ == "__main__":
    import uvicorn
    
    uvicorn.run(
        "app:app",
        host="0.0.0.0",
        port=8000,
        reload=settings.DEBUG,
        workers=4,
        log_level="info",
    )
