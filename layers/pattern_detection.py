"""
Layer 2: Transaction Pattern Detection
- CatBoost ML classifier for fraud detection
- Feature engineering from transaction data
- Velocity checks and anomaly detection
- SMOTE-balanced training assumed
"""

import logging
from datetime import datetime, timedelta
from typing import Dict, List, Optional, Any

import numpy as np
from catboost import CatBoostClassifier

from models import LayerScore, TransactionRequest
from redis_client import redis_client
from config import settings

logger = logging.getLogger(__name__)


class PatternDetectionLayer:
    """Layer 2: ML-based transaction pattern analysis"""
    
    def __init__(self):
        self.model: Optional[CatBoostClassifier] = None
        self._load_model()
        
        # Feature configuration
        self.feature_names = [
            "amount_log",
            "amount_deviation",
            "hour_of_day",
            "day_of_week",
            "is_weekend",
            "is_night_transaction",
            "merchant_novelty",
            "transaction_velocity_1h",
            "transaction_velocity_24h",
            "amount_velocity_1h",
            "time_since_last_txn",
            "device_consistency",
            "location_anomaly",
            "payee_risk_score"
        ]
    
    def _load_model(self):
        """Load pre-trained CatBoost model"""
        try:
            self.model = CatBoostClassifier()
            self.model.load_model(settings.CATBOOST_MODEL_PATH)
            logger.info("CatBoost model loaded successfully")
        except Exception as e:
            logger.warning(f"Could not load CatBoost model: {e}")
            logger.info("Using mock ML model for prototype")
            self.model = None
    
    async def analyze(
        self,
        transaction: TransactionRequest,
        user_history: Optional[Dict] = None
    ) -> LayerScore:
        """
        Analyze transaction patterns using ML model
        
        Returns LayerScore with fraud probability
        """
        flags = []
        details = {}
        
        try:
            # Extract features
            features = await self._extract_features(transaction, user_history)
            details["features"] = {k: round(v, 4) if isinstance(v, float) else v 
                                   for k, v in zip(self.feature_names, features)}
            
            # Get prediction
            if self.model:
                # Use actual model
                feature_array = np.array(features).reshape(1, -1)
                fraud_probability = self.model.predict_proba(feature_array)[0][1]
                confidence = 0.92  # Model's general confidence
            else:
                # Mock prediction for prototype
                fraud_probability, confidence = self._mock_prediction(features)
            
            # Identify specific risk flags
            flags = self._identify_risk_flags(features, details["features"])
            
            # Velocity check
            velocity_risk = await self._check_velocity(transaction)
            if velocity_risk > 0.7:
                flags.append("high_velocity_alert")
                fraud_probability = max(fraud_probability, velocity_risk * 0.8)
            details["velocity_risk"] = round(velocity_risk, 4)
            
            # Amount anomaly check
            if user_history:
                amount_score = self._check_amount_anomaly(
                    transaction.amount,
                    user_history.get("avg_amount", 0),
                    user_history.get("max_amount", 0)
                )
                if amount_score > 0.7:
                    flags.append("unusual_amount")
                details["amount_anomaly_score"] = round(amount_score, 4)
            
            final_score = min(fraud_probability, 1.0)
            
        except Exception as e:
            logger.error(f"Pattern detection error: {e}")
            flags.append("ml_error")
            final_score = 0.5
            confidence = 0.3
            details["error"] = str(e)
        
        return LayerScore(
            score=round(final_score, 4),
            confidence=round(confidence, 2),
            flags=flags,
            details=details
        )
    
    async def _extract_features(
        self,
        transaction: TransactionRequest,
        user_history: Optional[Dict]
    ) -> List[float]:
        """Extract ML features from transaction data"""
        
        # Default user history if not provided
        if not user_history:
            user_history = {
                "avg_amount": 2000.0,
                "max_amount": 10000.0,
                "total_transactions": 50,
                "frequent_payees": [],
                "usual_hours": [9, 10, 11, 12, 13, 14, 15, 16, 17, 18, 19, 20],
                "trusted_devices": []
            }
        
        now = transaction.timestamp
        
        # 1. Amount features
        amount_log = np.log1p(transaction.amount)
        avg_amount = user_history.get("avg_amount", 2000.0)
        amount_deviation = (transaction.amount - avg_amount) / max(avg_amount, 1) if avg_amount > 0 else 0
        
        # 2. Time features
        hour_of_day = now.hour
        day_of_week = now.weekday()
        is_weekend = 1.0 if day_of_week >= 5 else 0.0
        is_night = 1.0 if hour_of_day < 6 or hour_of_day > 23 else 0.0
        
        # 3. Merchant novelty (0 = known, 1 = new)
        frequent_payees = user_history.get("frequent_payees", [])
        merchant_novelty = 0.0 if transaction.payee_vpa in frequent_payees else 1.0
        
        # 4. Velocity features from Redis
        velocity_data = await redis_client.get_transaction_velocity(transaction.user_id)
        
        # Count transactions in last hour
        recent_timestamps = [
            datetime.fromisoformat(ts) for ts in velocity_data.get("timestamps", [])
            if datetime.fromisoformat(ts) > now - timedelta(hours=1)
        ]
        velocity_1h = len(recent_timestamps)
        
        # Count in last 24 hours
        daily_timestamps = [
            datetime.fromisoformat(ts) for ts in velocity_data.get("timestamps", [])
            if datetime.fromisoformat(ts) > now - timedelta(hours=24)
        ]
        velocity_24h = len(daily_timestamps)
        
        # Amount velocity (sum in last hour)
        amount_velocity = velocity_data.get("total_amount", 0)
        
        # 5. Time since last transaction
        if velocity_data.get("timestamps"):
            last_ts = max([datetime.fromisoformat(ts) for ts in velocity_data["timestamps"]])
            time_since_last = (now - last_ts).total_seconds() / 3600  # Hours
        else:
            time_since_last = 24.0  # Default to 24 hours
        
        # 6. Device consistency
        trusted_devices = user_history.get("trusted_devices", [])
        device_consistency = 1.0 if transaction.device_info.device_fingerprint in trusted_devices else 0.0
        
        # 7. Location anomaly (mock - would use actual geo comparison)
        location_anomaly = 0.0
        if transaction.device_info.latitude and transaction.device_info.longitude:
            # Mock: flag if location is unusual (would compare with historical)
            location_anomaly = 0.2  # Low anomaly by default
        
        # 8. Payee risk score (would come from payee database)
        payee_risk = 0.3  # Default moderate risk
        
        return [
            amount_log,
            amount_deviation,
            float(hour_of_day),
            float(day_of_week),
            is_weekend,
            is_night,
            merchant_novelty,
            float(velocity_1h),
            float(velocity_24h),
            amount_velocity,
            time_since_last,
            device_consistency,
            location_anomaly,
            payee_risk
        ]
    
    def _mock_prediction(self, features: List[float]) -> tuple:
        """Mock ML prediction for prototype when model not loaded"""
        
        # Simple rule-based mock that simulates ML behavior
        risk_score = 0.1  # Base risk
        
        # Amount deviation impact
        amount_dev = features[1]
        if abs(amount_dev) > 3:
            risk_score += 0.3
        elif abs(amount_dev) > 2:
            risk_score += 0.2
        elif abs(amount_dev) > 1:
            risk_score += 0.1
        
        # Night transaction
        if features[5] > 0.5:
            risk_score += 0.15
        
        # New merchant
        if features[6] > 0.5:
            risk_score += 0.1
        
        # High velocity
        if features[7] > 5:  # More than 5 txns in hour
            risk_score += 0.25
        elif features[7] > 3:
            risk_score += 0.15
        
        # Unknown device
        if features[11] < 0.5:
            risk_score += 0.1
        
        # Location anomaly
        risk_score += features[12] * 0.2
        
        # Add some randomness for realistic behavior
        import random
        risk_score += random.uniform(-0.05, 0.05)
        
        confidence = 0.85  # Mock model confidence
        
        return min(max(risk_score, 0), 1), confidence
    
    def _identify_risk_flags(self, features: List[float], feature_dict: Dict) -> List[str]:
        """Identify specific risk flags from features"""
        flags = []
        
        if abs(features[1]) > 2:  # Amount deviation
            flags.append("amount_deviation_high")
        
        if features[5] > 0.5:  # Night transaction
            flags.append("night_transaction")
        
        if features[6] > 0.5:  # New merchant
            flags.append("new_merchant")
        
        if features[7] > 3:  # Velocity 1h
            flags.append("rapid_transactions")
        
        if features[11] < 0.5:  # Device consistency
            flags.append("unfamiliar_device")
        
        return flags
    
    async def _check_velocity(self, transaction: TransactionRequest) -> float:
        """Check transaction velocity for anomalies"""
        velocity_data = await redis_client.get_transaction_velocity(transaction.user_id)
        
        count_1h = velocity_data.get("count", 0)
        total_amount = velocity_data.get("total_amount", 0)
        
        # Risk based on velocity
        risk = 0.0
        
        # More than 10 transactions in an hour is suspicious
        if count_1h > 10:
            risk = 0.9
        elif count_1h > 5:
            risk = 0.6
        elif count_1h > 3:
            risk = 0.3
        
        # High amount velocity
        if total_amount > 50000:  # More than 50k in velocity window
            risk = max(risk, 0.7)
        elif total_amount > 20000:
            risk = max(risk, 0.4)
        
        return risk
    
    def _check_amount_anomaly(
        self,
        amount: float,
        avg_amount: float,
        max_amount: float
    ) -> float:
        """Check if amount is anomalous for user"""
        if avg_amount == 0:
            return 0.5
        
        # Z-score like calculation
        deviation = abs(amount - avg_amount) / avg_amount
        
        # Check against historical max
        if amount > max_amount * 1.5:
            return 0.8
        
        if deviation > 3:
            return 0.9
        elif deviation > 2:
            return 0.6
        elif deviation > 1:
            return 0.3
        
        return 0.1


# Global instance
pattern_detection_layer = PatternDetectionLayer()
