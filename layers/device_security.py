"""
Layer 3: Device Security Analysis
- Root/Jailbreak detection
- VPN/Proxy detection
- Public WiFi detection
- Device fingerprint consistency
"""

import hashlib
import ipaddress
import logging
from typing import Dict, List, Optional, Tuple, Any

from models import LayerScore, DeviceInfo
from redis_client import redis_client

logger = logging.getLogger(__name__)


# ============== Mock Data for Prototype ==============

# Known VPN/Proxy IP ranges (mock - in production would use IP intelligence API)
MOCK_VPN_IP_RANGES = [
    "10.8.0.0/24",      # Common OpenVPN range
    "172.16.0.0/16",    # Private range often used by VPNs
]

# Known public WiFi patterns
PUBLIC_WIFI_PATTERNS = [
    "192.168.0.",       # Common hotel/cafe WiFi
    "10.0.0.",          # Airport WiFi pattern
]

# Suspicious device models (emulators, etc.)
SUSPICIOUS_DEVICE_MODELS = [
    "sdk_gphone",
    "emulator",
    "android sdk built for x86",
    "genymotion",
    "bluestacks",
    "nox",
]

# Root detection indicators (mock - in production would use SafetyNet/Play Integrity)
ROOT_INDICATORS = [
    "magisk",
    "supersu",
    "kingroot",
    "cf.lumen",
]


class DeviceSecurityLayer:
    """Layer 3: Device security and integrity checks"""
    
    def __init__(self):
        self.vpn_networks = [ipaddress.ip_network(r) for r in MOCK_VPN_IP_RANGES]
    
    async def analyze(
        self,
        device_info: DeviceInfo,
        user_id: str
    ) -> LayerScore:
        """
        Perform comprehensive device security analysis
        
        Returns LayerScore with security assessment
        """
        flags = []
        details = {}
        risk_scores = []
        confidence = 0.88
        
        try:
            # 1. Check for rooted/jailbroken device
            root_risk, root_flags = self._check_root_status(device_info)
            risk_scores.append(root_risk)
            flags.extend(root_flags)
            details["root_check"] = {
                "risk": round(root_risk, 2),
                "is_rooted": root_risk > 0.5
            }
            
            # 2. Check for emulator
            emulator_risk, emulator_flags = self._check_emulator(device_info)
            risk_scores.append(emulator_risk)
            flags.extend(emulator_flags)
            details["emulator_check"] = {
                "risk": round(emulator_risk, 2),
                "is_emulator": device_info.is_emulator or emulator_risk > 0.5
            }
            
            # 3. Check VPN/Proxy usage
            vpn_risk, vpn_flags = self._check_vpn_proxy(device_info.ip_address)
            risk_scores.append(vpn_risk)
            flags.extend(vpn_flags)
            details["vpn_check"] = {
                "risk": round(vpn_risk, 2),
                "detected": vpn_risk > 0.3
            }
            
            # 4. Check network type
            network_risk, network_flags = self._check_network_security(device_info)
            risk_scores.append(network_risk)
            flags.extend(network_flags)
            details["network_security"] = {
                "type": device_info.network_type,
                "risk": round(network_risk, 2)
            }
            
            # 5. Verify device fingerprint consistency
            fingerprint_risk, fp_flags = await self._verify_fingerprint(
                user_id,
                device_info
            )
            risk_scores.append(fingerprint_risk)
            flags.extend(fp_flags)
            details["fingerprint_verification"] = {
                "risk": round(fingerprint_risk, 2),
                "is_consistent": fingerprint_risk < 0.3
            }
            
            # 6. Check device age/first seen
            device_age_risk = await self._check_device_age(user_id, device_info)
            risk_scores.append(device_age_risk)
            if device_age_risk > 0.5:
                flags.append("new_device")
            details["device_age_risk"] = round(device_age_risk, 2)
            
            # 7. App version check
            app_risk = self._check_app_version(device_info.app_version)
            risk_scores.append(app_risk)
            if app_risk > 0.5:
                flags.append("outdated_app")
            details["app_version_risk"] = round(app_risk, 2)
            
            # Calculate weighted average
            weights = [0.2, 0.15, 0.15, 0.1, 0.2, 0.1, 0.1]  # Weights for each check
            final_score = sum(s * w for s, w in zip(risk_scores, weights))
            
            # Boost score if multiple flags
            if len(flags) >= 3:
                final_score = min(final_score * 1.2, 1.0)
            
        except Exception as e:
            logger.error(f"Device security analysis error: {e}")
            flags.append("security_check_error")
            final_score = 0.5
            confidence = 0.3
            details["error"] = str(e)
        
        return LayerScore(
            score=round(min(final_score, 1.0), 4),
            confidence=round(confidence, 2),
            flags=flags,
            details=details
        )
    
    def _check_root_status(self, device_info: DeviceInfo) -> Tuple[float, List[str]]:
        """
        Check for rooted/jailbroken device indicators
        Mock implementation - in production would use device attestation
        """
        flags = []
        risk = 0.0
        
        # Check device model for root indicators
        model_lower = device_info.device_model.lower()
        for indicator in ROOT_INDICATORS:
            if indicator in model_lower:
                flags.append(f"root_indicator:{indicator}")
                risk = 0.9
                break
        
        # Check OS version for suspicious patterns
        os_lower = device_info.os_version.lower()
        if "custom" in os_lower or "modded" in os_lower:
            flags.append("custom_rom")
            risk = max(risk, 0.7)
        
        # Mock SafetyNet-like check
        # In production, this would call actual device attestation
        if self._mock_safety_net_check(device_info):
            risk = max(risk, 0.8)
            flags.append("failed_attestation")
        
        return risk, flags
    
    def _mock_safety_net_check(self, device_info: DeviceInfo) -> bool:
        """Mock SafetyNet/Play Integrity check"""
        # Simulate failure for suspicious devices
        suspicious_patterns = ["test", "debug", "dev"]
        model_lower = device_info.device_model.lower()
        return any(p in model_lower for p in suspicious_patterns)
    
    def _check_emulator(self, device_info: DeviceInfo) -> Tuple[float, List[str]]:
        """Check if device is an emulator"""
        flags = []
        risk = 0.0
        
        # Direct emulator flag
        if device_info.is_emulator:
            flags.append("emulator_flagged")
            risk = 0.95
        
        # Check device model
        model_lower = device_info.device_model.lower()
        for sus_model in SUSPICIOUS_DEVICE_MODELS:
            if sus_model in model_lower:
                flags.append(f"suspicious_model:{sus_model}")
                risk = max(risk, 0.9)
                break
        
        # Check for x86 architecture in Android (common in emulators)
        if "x86" in device_info.os_version.lower():
            flags.append("x86_architecture")
            risk = max(risk, 0.7)
        
        return risk, flags
    
    def _check_vpn_proxy(self, ip_address: str) -> Tuple[float, List[str]]:
        """Check if connection is through VPN or proxy"""
        flags = []
        risk = 0.0
        
        try:
            ip = ipaddress.ip_address(ip_address)
            
            # Check against known VPN ranges
            for network in self.vpn_networks:
                if ip in network:
                    flags.append("vpn_detected")
                    risk = 0.6
                    break
            
            # Check for datacenter IPs (often used by proxies)
            # Mock check - in production would use IP intelligence service
            if self._is_datacenter_ip(ip_address):
                flags.append("datacenter_ip")
                risk = max(risk, 0.7)
            
            # Check for Tor exit nodes (mock)
            if self._is_tor_exit(ip_address):
                flags.append("tor_exit_node")
                risk = 0.95
                
        except ValueError:
            flags.append("invalid_ip")
            risk = 0.5
        
        return risk, flags
    
    def _is_datacenter_ip(self, ip: str) -> bool:
        """Mock datacenter IP check"""
        # In production, would use MaxMind or similar
        datacenter_prefixes = ["104.", "35.", "34."]
        return any(ip.startswith(p) for p in datacenter_prefixes)
    
    def _is_tor_exit(self, ip: str) -> bool:
        """Mock Tor exit node check"""
        # In production, would check against Tor exit list
        return False
    
    def _check_network_security(self, device_info: DeviceInfo) -> Tuple[float, List[str]]:
        """Check network type security"""
        flags = []
        risk = 0.0
        
        network_type = device_info.network_type.lower()
        
        if network_type == "vpn":
            flags.append("vpn_network")
            risk = 0.5
        elif network_type == "wifi":
            # Check for public WiFi patterns
            for pattern in PUBLIC_WIFI_PATTERNS:
                if device_info.ip_address.startswith(pattern):
                    flags.append("possible_public_wifi")
                    risk = 0.4
                    break
        elif network_type == "mobile":
            # Mobile data is generally safer
            risk = 0.1
        
        return risk, flags
    
    async def _verify_fingerprint(
        self,
        user_id: str,
        device_info: DeviceInfo
    ) -> Tuple[float, List[str]]:
        """Verify device fingerprint consistency"""
        flags = []
        risk = 0.0
        
        fingerprint = device_info.device_fingerprint
        
        # Get stored fingerprint data
        stored_data = await redis_client.get_device_fingerprint(user_id, fingerprint)
        
        if stored_data:
            # Known device - verify consistency
            if stored_data.get("device_model") != device_info.device_model:
                flags.append("device_model_mismatch")
                risk = 0.7
            
            if stored_data.get("os_version") != device_info.os_version:
                # OS version changes are normal (updates)
                risk = max(risk, 0.1)
            
        else:
            # New fingerprint for this user
            user_devices = await redis_client.get_user_devices(user_id)
            
            if len(user_devices) > 5:
                flags.append("too_many_devices")
                risk = 0.6
            elif len(user_devices) > 0:
                flags.append("new_device_for_user")
                risk = 0.3
            else:
                # First device - low risk
                risk = 0.2
            
            # Store new fingerprint
            await redis_client.store_device_fingerprint(
                user_id,
                fingerprint,
                {
                    "device_model": device_info.device_model,
                    "os_version": device_info.os_version,
                    "first_seen": device_info.app_version,
                }
            )
        
        return risk, flags
    
    async def _check_device_age(
        self,
        user_id: str,
        device_info: DeviceInfo
    ) -> float:
        """Check how long device has been associated with user"""
        stored_data = await redis_client.get_device_fingerprint(
            user_id,
            device_info.device_fingerprint
        )
        
        if not stored_data:
            # Brand new device
            return 0.5
        
        # Device is known
        return 0.1
    
    def _check_app_version(self, app_version: str) -> float:
        """Check if app version is current and secure"""
        try:
            # Parse version (e.g., "5.2.1")
            parts = [int(p) for p in app_version.split(".")]
            major = parts[0] if len(parts) > 0 else 0
            minor = parts[1] if len(parts) > 1 else 0
            
            # Mock: current version is 5.x
            if major < 5:
                return 0.7  # Very outdated
            elif major == 5 and minor < 1:
                return 0.3  # Slightly outdated
            else:
                return 0.0  # Current
                
        except (ValueError, IndexError):
            return 0.4  # Unknown version format


# Global instance
device_security_layer = DeviceSecurityLayer()
