"""
Test client for UPI Fraud Detection API
Run various test scenarios
"""

import asyncio
import httpx
import json
from datetime import datetime


BASE_URL = "http://localhost:8000"


# ============== Test Transactions ==============

# Normal transaction - should APPROVE
NORMAL_TRANSACTION = {
    "transaction_id": "TXN_NORMAL_001",
    "user_id": "USER001",
    "amount": 1500.00,
    "payee_vpa": "merchant@oksbi",
    "payee_name": "ABC Store",
    "transaction_type": "p2m",
    "timestamp": datetime.utcnow().isoformat(),
    "qr_data": {
        "raw_data": "upi://pay?pa=merchant@oksbi&pn=ABC%20Store&am=1500&cu=INR",
        "scan_timestamp": datetime.utcnow().isoformat()
    },
    "device_info": {
        "device_id": "DEV001",
        "device_model": "Samsung Galaxy S21",
        "os_version": "Android 13",
        "app_version": "5.2.1",
        "is_emulator": False,
        "ip_address": "192.168.1.100",
        "network_type": "mobile",
        "latitude": 28.6139,
        "longitude": 77.2090,
        "device_fingerprint": "abc123hash"
    }
}

# Suspicious transaction - should VERIFY
SUSPICIOUS_TRANSACTION = {
    "transaction_id": "TXN_SUSPICIOUS_001",
    "user_id": "USER001",
    "amount": 25000.00,  # High amount
    "payee_vpa": "unknown@ybl",  # Unknown merchant
    "payee_name": "Unknown Seller",
    "transaction_type": "p2m",
    "timestamp": datetime.utcnow().isoformat(),
    "qr_data": {
        "raw_data": "upi://pay?pa=unknown@ybl&pn=Unknown%20Seller&am=25000&cu=INR",
        "scan_timestamp": datetime.utcnow().isoformat()
    },
    "device_info": {
        "device_id": "DEV002",
        "device_model": "Xiaomi Redmi Note 10",
        "os_version": "Android 12",
        "app_version": "5.1.0",
        "is_emulator": False,
        "ip_address": "10.0.0.50",  # Suspicious IP
        "network_type": "wifi",
        "device_fingerprint": "newdevice456"  # New device
    }
}

# Fraudulent transaction - should BLOCK
FRAUD_TRANSACTION = {
    "transaction_id": "TXN_FRAUD_001",
    "user_id": "USER001",
    "amount": 50000.00,  # Very high amount
    "payee_vpa": "lottery_winner_claim@fake",  # Phishing pattern
    "payee_name": "Claim Your Prize",
    "transaction_type": "p2p",
    "timestamp": datetime.utcnow().isoformat(),
    "qr_data": {
        "raw_data": "upi://pay?pa=lottery_winner_claim@fake&pn=Claim%20Prize&am=50000",
        "scan_timestamp": datetime.utcnow().isoformat()
    },
    "device_info": {
        "device_id": "EMU001",
        "device_model": "sdk_gphone_x86",  # Emulator
        "os_version": "Android 11 x86",
        "app_version": "4.0.0",  # Old version
        "is_emulator": True,
        "ip_address": "104.28.12.34",  # Datacenter IP
        "network_type": "vpn",
        "device_fingerprint": "emulator789"
    }
}


async def test_health():
    """Test health endpoint"""
    async with httpx.AsyncClient() as client:
        response = await client.get(f"{BASE_URL}/health")
        print("Health Check:")
        print(json.dumps(response.json(), indent=2))
        print("-" * 50)
        return response.json()


async def test_transaction(name: str, transaction: dict):
    """Test a transaction"""
    async with httpx.AsyncClient(timeout=30.0) as client:
        print(f"\n{'='*50}")
        print(f"Testing: {name}")
        print(f"Transaction ID: {transaction['transaction_id']}")
        print(f"Amount: ₹{transaction['amount']:,.2f}")
        print(f"Payee: {transaction['payee_vpa']}")
        print("="*50)
        
        try:
            start_time = datetime.now()
            response = await client.post(
                f"{BASE_URL}/analyze_transaction",
                json=transaction
            )
            latency = (datetime.now() - start_time).total_seconds() * 1000
            
            result = response.json()
            
            print(f"\nResult:")
            print(f"  Risk Score: {result['risk_score']:.4f}")
            print(f"  Decision: {result['decision'].upper()}")
            print(f"  Latency: {latency:.2f}ms (API reported: {result['details']['processing_time_ms']:.2f}ms)")
            
            print(f"\nLayer Scores:")
            print(f"  QR Validation: {result['details']['qr_validation']['score']:.4f}")
            print(f"  Pattern Analysis: {result['details']['pattern_analysis']['score']:.4f}")
            print(f"  Device Security: {result['details']['device_security']['score']:.4f}")
            
            all_flags = (
                result['details']['qr_validation']['flags'] +
                result['details']['pattern_analysis']['flags'] +
                result['details']['device_security']['flags']
            )
            if all_flags:
                print(f"\nRisk Flags:")
                for flag in all_flags:
                    print(f"  ⚠️  {flag}")
            
            if result['recommendations']:
                print(f"\nRecommendations:")
                for rec in result['recommendations']:
                    print(f"  📋 {rec}")
            
            return result
            
        except Exception as e:
            print(f"Error: {e}")
            return None


async def run_latency_test(num_requests: int = 10):
    """Test latency with multiple requests"""
    print(f"\n{'='*50}")
    print(f"Latency Test: {num_requests} requests")
    print("="*50)
    
    latencies = []
    
    async with httpx.AsyncClient(timeout=30.0) as client:
        for i in range(num_requests):
            transaction = NORMAL_TRANSACTION.copy()
            transaction["transaction_id"] = f"TXN_LATENCY_{i:03d}"
            
            start_time = datetime.now()
            response = await client.post(
                f"{BASE_URL}/analyze_transaction",
                json=transaction
            )
            latency = (datetime.now() - start_time).total_seconds() * 1000
            latencies.append(latency)
            print(f"  Request {i+1}: {latency:.2f}ms")
    
    avg_latency = sum(latencies) / len(latencies)
    min_latency = min(latencies)
    max_latency = max(latencies)
    
    print(f"\nLatency Statistics:")
    print(f"  Average: {avg_latency:.2f}ms")
    print(f"  Min: {min_latency:.2f}ms")
    print(f"  Max: {max_latency:.2f}ms")
    print(f"  Target (<250ms): {'✅ PASS' if avg_latency < 250 else '❌ FAIL'}")


async def main():
    """Run all tests"""
    print("UPI Fraud Detection API - Test Suite")
    print("="*50)
    
    # Health check
    await test_health()
    
    # Test transactions
    await test_transaction("Normal Transaction", NORMAL_TRANSACTION)
    await test_transaction("Suspicious Transaction", SUSPICIOUS_TRANSACTION)
    await test_transaction("Fraudulent Transaction", FRAUD_TRANSACTION)
    
    # Latency test
    await run_latency_test(10)
    
    print("\n" + "="*50)
    print("Test Suite Complete!")
    print("="*50)


if __name__ == "__main__":
    asyncio.run(main())
