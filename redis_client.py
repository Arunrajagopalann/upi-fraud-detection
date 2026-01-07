"""
Redis client for caching blacklists and device fingerprints
"""

import json
import logging
from typing import Optional, List, Any, Dict
from datetime import timedelta

import redis.asyncio as redis
from redis.asyncio.connection import ConnectionPool

from config import settings

logger = logging.getLogger(__name__)


class RedisClient:
    """Async Redis client wrapper for fraud detection caching"""
    
    # Key prefixes
    PREFIX_BLACKLIST = "blacklist:"
    PREFIX_FINGERPRINT = "fingerprint:"
    PREFIX_RATE_LIMIT = "rate_limit:"
    PREFIX_MERCHANT = "merchant:"
    PREFIX_USER_VELOCITY = "velocity:"
    
    # TTL settings
    TTL_BLACKLIST = timedelta(hours=24)
    TTL_FINGERPRINT = timedelta(days=30)
    TTL_MERCHANT = timedelta(hours=6)
    TTL_VELOCITY = timedelta(hours=1)
    
    def __init__(self):
        self.pool: Optional[ConnectionPool] = None
        self.client: Optional[redis.Redis] = None
    
    async def connect(self):
        """Initialize Redis connection pool"""
        try:
            self.pool = ConnectionPool(
                host=settings.REDIS_HOST,
                port=settings.REDIS_PORT,
                db=settings.REDIS_DB,
                password=settings.REDIS_PASSWORD if settings.REDIS_PASSWORD else None,
                max_connections=50,
                decode_responses=True
            )
            self.client = redis.Redis(connection_pool=self.pool)
            await self.client.ping()
            logger.info("Redis connection established")
        except Exception as e:
            logger.error(f"Redis connection failed: {e}")
            raise
    
    async def disconnect(self):
        """Close Redis connections"""
        if self.client:
            await self.client.close()
        if self.pool:
            await self.pool.disconnect()
        logger.info("Redis connection closed")
    
    async def health_check(self) -> bool:
        """Check Redis connectivity"""
        try:
            if self.client:
                await self.client.ping()
                return True
            return False
        except Exception:
            return False
    
    # ============== Blacklist Operations ==============
    
    async def is_blacklisted(self, entry_type: str, value: str) -> bool:
        """Check if a value is in the blacklist"""
        key = f"{self.PREFIX_BLACKLIST}{entry_type}:{value}"
        try:
            result = await self.client.exists(key)
            return bool(result)
        except Exception as e:
            logger.error(f"Blacklist check failed: {e}")
            return False
    
    async def add_to_blacklist(self, entry_type: str, value: str, reason: str = ""):
        """Add entry to blacklist cache"""
        key = f"{self.PREFIX_BLACKLIST}{entry_type}:{value}"
        try:
            await self.client.setex(
                key,
                self.TTL_BLACKLIST,
                json.dumps({"reason": reason, "type": entry_type})
            )
        except Exception as e:
            logger.error(f"Failed to add to blacklist: {e}")
    
    async def get_blacklist_set(self, entry_type: str) -> set:
        """Get all blacklisted values of a type"""
        pattern = f"{self.PREFIX_BLACKLIST}{entry_type}:*"
        try:
            keys = []
            async for key in self.client.scan_iter(match=pattern, count=1000):
                keys.append(key.split(":")[-1])
            return set(keys)
        except Exception as e:
            logger.error(f"Failed to get blacklist: {e}")
            return set()
    
    # ============== Device Fingerprint Operations ==============
    
    async def get_device_fingerprint(self, user_id: str, fingerprint: str) -> Optional[Dict]:
        """Get stored device fingerprint data"""
        key = f"{self.PREFIX_FINGERPRINT}{user_id}:{fingerprint}"
        try:
            data = await self.client.get(key)
            return json.loads(data) if data else None
        except Exception as e:
            logger.error(f"Failed to get fingerprint: {e}")
            return None
    
    async def store_device_fingerprint(self, user_id: str, fingerprint: str, data: Dict):
        """Store device fingerprint data"""
        key = f"{self.PREFIX_FINGERPRINT}{user_id}:{fingerprint}"
        try:
            await self.client.setex(
                key,
                self.TTL_FINGERPRINT,
                json.dumps(data)
            )
        except Exception as e:
            logger.error(f"Failed to store fingerprint: {e}")
    
    async def get_user_devices(self, user_id: str) -> List[str]:
        """Get all known device fingerprints for a user"""
        pattern = f"{self.PREFIX_FINGERPRINT}{user_id}:*"
        try:
            devices = []
            async for key in self.client.scan_iter(match=pattern, count=100):
                devices.append(key.split(":")[-1])
            return devices
        except Exception as e:
            logger.error(f"Failed to get user devices: {e}")
            return []
    
    # ============== Merchant Cache Operations ==============
    
    async def get_merchant_info(self, vpa: str) -> Optional[Dict]:
        """Get cached merchant info"""
        key = f"{self.PREFIX_MERCHANT}{vpa}"
        try:
            data = await self.client.get(key)
            return json.loads(data) if data else None
        except Exception as e:
            logger.error(f"Failed to get merchant info: {e}")
            return None
    
    async def cache_merchant_info(self, vpa: str, data: Dict):
        """Cache merchant info"""
        key = f"{self.PREFIX_MERCHANT}{vpa}"
        try:
            await self.client.setex(key, self.TTL_MERCHANT, json.dumps(data))
        except Exception as e:
            logger.error(f"Failed to cache merchant info: {e}")
    
    # ============== Transaction Velocity ==============
    
    async def get_transaction_velocity(self, user_id: str) -> Dict:
        """Get user's transaction velocity metrics"""
        key = f"{self.PREFIX_USER_VELOCITY}{user_id}"
        try:
            data = await self.client.get(key)
            if data:
                return json.loads(data)
            return {"count": 0, "total_amount": 0.0, "timestamps": []}
        except Exception as e:
            logger.error(f"Failed to get velocity: {e}")
            return {"count": 0, "total_amount": 0.0, "timestamps": []}
    
    async def update_transaction_velocity(self, user_id: str, amount: float, timestamp: str):
        """Update user's transaction velocity"""
        key = f"{self.PREFIX_USER_VELOCITY}{user_id}"
        try:
            current = await self.get_transaction_velocity(user_id)
            current["count"] += 1
            current["total_amount"] += amount
            current["timestamps"].append(timestamp)
            # Keep only last 100 timestamps
            current["timestamps"] = current["timestamps"][-100:]
            await self.client.setex(key, self.TTL_VELOCITY, json.dumps(current))
        except Exception as e:
            logger.error(f"Failed to update velocity: {e}")
    
    # ============== Rate Limiting ==============
    
    async def check_rate_limit(self, identifier: str, limit: int, window_seconds: int) -> bool:
        """Check if rate limit is exceeded"""
        key = f"{self.PREFIX_RATE_LIMIT}{identifier}"
        try:
            current = await self.client.incr(key)
            if current == 1:
                await self.client.expire(key, window_seconds)
            return current <= limit
        except Exception as e:
            logger.error(f"Rate limit check failed: {e}")
            return True  # Allow on error


# Global Redis client instance
redis_client = RedisClient()
