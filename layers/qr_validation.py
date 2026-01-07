"""
Layer 1: QR Code / Link Validation
- QR Decoding with pyzbar
- Phishing blacklist check via Redis
- Image tampering detection with OpenCV
- Merchant verification (blockchain-like mock)
"""

import base64
import hashlib
import logging
import re
from typing import Optional, Dict, Tuple, Any
from urllib.parse import urlparse, parse_qs

import cv2
import numpy as np
from pyzbar.pyzbar import decode as decode_qr
from pyzbar.pyzbar import ZBarSymbol

from models import LayerScore, QRData
from redis_client import redis_client

logger = logging.getLogger(__name__)


# ============== Mock Blockchain Merchant Registry ==============
# In production, this would be a distributed ledger or verified database

MOCK_VERIFIED_MERCHANTS = {
    "merchant@oksbi": {
        "name": "ABC Store",
        "category": "retail",
        "verified": True,
        "hash": "a1b2c3d4e5f6789",
        "trust_score": 0.95
    },
    "shop@ybl": {
        "name": "XYZ Shop",
        "category": "retail",
        "verified": True,
        "hash": "f6e5d4c3b2a1987",
        "trust_score": 0.90
    },
    "restaurant@paytm": {
        "name": "Food Palace",
        "category": "food",
        "verified": True,
        "hash": "1a2b3c4d5e6f789",
        "trust_score": 0.88
    },
    "utility@hdfcbank": {
        "name": "Electricity Board",
        "category": "utility",
        "verified": True,
        "hash": "9f8e7d6c5b4a321",
        "trust_score": 0.99
    }
}

# Mock phishing patterns
PHISHING_PATTERNS = [
    r".*free.*reward.*",
    r".*lottery.*winner.*",
    r".*claim.*prize.*",
    r".*urgent.*verify.*",
    r".*kyc.*update.*required.*",
]


class QRValidationLayer:
    """Layer 1: QR/Link validation and security checks"""
    
    def __init__(self):
        self.phishing_regex = [re.compile(p, re.IGNORECASE) for p in PHISHING_PATTERNS]
    
    async def analyze(
        self,
        qr_data: Optional[QRData],
        payee_vpa: str,
        amount: float
    ) -> LayerScore:
        """
        Perform complete QR/Link validation analysis
        
        Returns LayerScore with risk assessment
        """
        flags = []
        details = {}
        risk_scores = []
        confidence = 0.9
        
        try:
            # 1. Parse and validate UPI link
            if qr_data and qr_data.raw_data:
                upi_data = self._parse_upi_link(qr_data.raw_data)
                details["upi_parsed"] = upi_data
                
                # Check for link tampering
                if upi_data:
                    link_risk, link_flags = await self._validate_upi_link(
                        upi_data, payee_vpa, amount
                    )
                    risk_scores.append(link_risk)
                    flags.extend(link_flags)
                else:
                    flags.append("invalid_upi_format")
                    risk_scores.append(0.8)
            
            # 2. Check QR image for tampering (if image provided)
            if qr_data and qr_data.image_base64:
                tampering_score, tampering_flags = self._detect_qr_tampering(
                    qr_data.image_base64
                )
                risk_scores.append(tampering_score)
                flags.extend(tampering_flags)
                details["tampering_check"] = True
            else:
                details["tampering_check"] = False
            
            # 3. Check VPA against blacklist
            is_blacklisted = await redis_client.is_blacklisted("vpa", payee_vpa)
            if is_blacklisted:
                flags.append("blacklisted_vpa")
                risk_scores.append(1.0)
            details["blacklist_checked"] = True
            
            # 4. Check for phishing patterns
            phishing_detected, phishing_flags = self._detect_phishing(
                qr_data.raw_data if qr_data else "",
                payee_vpa
            )
            if phishing_detected:
                risk_scores.append(0.9)
                flags.extend(phishing_flags)
            
            # 5. Verify merchant (blockchain-like check)
            merchant_info = await self._verify_merchant(payee_vpa)
            details["merchant_verified"] = merchant_info.get("verified", False)
            details["merchant_trust_score"] = merchant_info.get("trust_score", 0.5)
            
            if not merchant_info.get("verified"):
                flags.append("unverified_merchant")
                risk_scores.append(0.4)
            else:
                risk_scores.append(1 - merchant_info.get("trust_score", 0.5))
            
            # Calculate final score
            if risk_scores:
                final_score = sum(risk_scores) / len(risk_scores)
            else:
                final_score = 0.3  # Default moderate risk if no data
                confidence = 0.5
            
            # Cap at 1.0
            final_score = min(final_score, 1.0)
            
        except Exception as e:
            logger.error(f"QR validation error: {e}")
            flags.append("validation_error")
            final_score = 0.5
            confidence = 0.3
            details["error"] = str(e)
        
        return LayerScore(
            score=round(final_score, 4),
            confidence=round(confidence, 2),
            flags=flags,
            details=details
        )
    
    def _parse_upi_link(self, raw_data: str) -> Optional[Dict[str, Any]]:
        """Parse UPI deep link format"""
        try:
            # UPI format: upi://pay?pa=VPA&pn=Name&am=Amount&cu=INR&tn=Note
            if not raw_data.startswith("upi://"):
                return None
            
            parsed = urlparse(raw_data)
            params = parse_qs(parsed.query)
            
            return {
                "scheme": parsed.scheme,
                "action": parsed.netloc,
                "payee_vpa": params.get("pa", [None])[0],
                "payee_name": params.get("pn", [None])[0],
                "amount": params.get("am", [None])[0],
                "currency": params.get("cu", ["INR"])[0],
                "note": params.get("tn", [None])[0],
                "merchant_code": params.get("mc", [None])[0],
                "reference": params.get("tr", [None])[0],
            }
        except Exception as e:
            logger.error(f"UPI link parse error: {e}")
            return None
    
    async def _validate_upi_link(
        self,
        upi_data: Dict,
        expected_vpa: str,
        expected_amount: float
    ) -> Tuple[float, list]:
        """Validate UPI link data consistency"""
        flags = []
        risk = 0.0
        
        # Check VPA mismatch
        if upi_data.get("payee_vpa") and upi_data["payee_vpa"] != expected_vpa:
            flags.append("vpa_mismatch")
            risk += 0.7
        
        # Check amount mismatch
        link_amount = upi_data.get("amount")
        if link_amount:
            try:
                link_amt = float(link_amount)
                if abs(link_amt - expected_amount) > 0.01:
                    flags.append("amount_mismatch")
                    risk += 0.8
            except ValueError:
                flags.append("invalid_amount_format")
                risk += 0.3
        
        # Check for suspicious merchant codes
        mc = upi_data.get("merchant_code")
        if mc and mc.startswith("0000"):
            flags.append("suspicious_merchant_code")
            risk += 0.4
        
        return min(risk, 1.0), flags
    
    def _detect_qr_tampering(self, image_base64: str) -> Tuple[float, list]:
        """
        Detect QR code image tampering using OpenCV
        Checks for blur, pixelation, and editing artifacts
        """
        flags = []
        risk = 0.0
        
        try:
            # Decode base64 image
            image_data = base64.b64decode(image_base64)
            nparr = np.frombuffer(image_data, np.uint8)
            img = cv2.imdecode(nparr, cv2.IMREAD_COLOR)
            
            if img is None:
                flags.append("invalid_image")
                return 0.6, flags
            
            gray = cv2.cvtColor(img, cv2.COLOR_BGR2GRAY)
            
            # 1. Check for blur using Laplacian variance
            laplacian_var = cv2.Laplacian(gray, cv2.CV_64F).var()
            if laplacian_var < 100:  # Too blurry
                flags.append("excessive_blur")
                risk += 0.5
            
            # 2. Check for excessive pixelation
            # Compare original with downscaled-upscaled version
            small = cv2.resize(gray, (50, 50))
            upscaled = cv2.resize(small, gray.shape[::-1])
            diff = cv2.absdiff(gray, upscaled)
            pixelation_score = np.mean(diff)
            
            if pixelation_score < 10:  # Too similar = likely pixelated
                flags.append("pixelation_detected")
                risk += 0.4
            
            # 3. Check for JPEG artifacts (compression anomalies)
            # High frequency components analysis
            dft = cv2.dft(np.float32(gray), flags=cv2.DFT_COMPLEX_OUTPUT)
            dft_shift = np.fft.fftshift(dft)
            magnitude = cv2.magnitude(dft_shift[:, :, 0], dft_shift[:, :, 1])
            
            # Check for unusual patterns in frequency domain
            high_freq_ratio = np.sum(magnitude[magnitude > np.mean(magnitude) * 3]) / np.sum(magnitude)
            if high_freq_ratio > 0.5:
                flags.append("editing_artifacts")
                risk += 0.3
            
            # 4. Validate QR can be decoded
            qr_codes = decode_qr(img, symbols=[ZBarSymbol.QRCODE])
            if not qr_codes:
                flags.append("qr_decode_failed")
                risk += 0.4
            
            # 5. Check for multiple QR codes (overlay attack)
            if len(qr_codes) > 1:
                flags.append("multiple_qr_detected")
                risk += 0.8
            
        except Exception as e:
            logger.error(f"QR tampering detection error: {e}")
            flags.append("tampering_check_error")
            risk = 0.3
        
        return min(risk, 1.0), flags
    
    def _detect_phishing(self, raw_data: str, vpa: str) -> Tuple[bool, list]:
        """Detect phishing patterns in QR data"""
        flags = []
        combined_text = f"{raw_data} {vpa}".lower()
        
        for pattern in self.phishing_regex:
            if pattern.search(combined_text):
                flags.append("phishing_pattern_detected")
                return True, flags
        
        # Check for suspicious VPA patterns
        suspicious_keywords = ["govt", "refund", "cashback", "lucky", "winner"]
        for keyword in suspicious_keywords:
            if keyword in vpa.lower():
                flags.append(f"suspicious_vpa_keyword:{keyword}")
                return True, flags
        
        return False, flags
    
    async def _verify_merchant(self, vpa: str) -> Dict[str, Any]:
        """
        Verify merchant using blockchain-like hash verification
        Mock implementation - in production would check distributed ledger
        """
        # First check Redis cache
        cached = await redis_client.get_merchant_info(vpa)
        if cached:
            return cached
        
        # Check mock blockchain registry
        if vpa in MOCK_VERIFIED_MERCHANTS:
            merchant = MOCK_VERIFIED_MERCHANTS[vpa]
            # Verify hash (mock blockchain verification)
            expected_hash = self._compute_merchant_hash(vpa, merchant["name"])
            if merchant["hash"] == expected_hash[:15]:  # Simplified check
                merchant["verified"] = True
            else:
                merchant["verified"] = False
                merchant["trust_score"] = 0.3
            
            # Cache result
            await redis_client.cache_merchant_info(vpa, merchant)
            return merchant
        
        # Unknown merchant
        return {
            "name": "Unknown",
            "category": "unknown",
            "verified": False,
            "trust_score": 0.5
        }
    
    def _compute_merchant_hash(self, vpa: str, name: str) -> str:
        """Compute blockchain-like verification hash"""
        data = f"{vpa}:{name}:mastek_hackathon_2026"
        return hashlib.sha256(data.encode()).hexdigest()


# Global instance
qr_validation_layer = QRValidationLayer()
