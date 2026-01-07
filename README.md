# UPI Fraud Detection System

Real-time UPI fraud detection system built with FastAPI for the Mastek Hackathon.

## 🚀 Features

- **Real-time Analysis**: Target latency <250ms using async parallel processing
- **Three-Layer Detection**:
  - **Layer 1**: QR/Link Validation (phishing, tampering, merchant verification)
  - **Layer 2**: ML Pattern Detection (CatBoost classifier with SMOTE balancing)
  - **Layer 3**: Device Security (root detection, VPN/proxy, fingerprinting)
- **Weighted Risk Scoring**: Final Risk = 0.25×QR + 0.50×ML + 0.25×Device
- **Decision Thresholds**: Approve (0-0.3), Verify (0.3-0.6), Block (0.6-1.0)

## 🏗️ Architecture

```
┌─────────────────────────────────────────────────────────────────┐
│                        FastAPI Application                       │
├─────────────────────────────────────────────────────────────────┤
│  POST /analyze_transaction                                       │
│  ┌─────────────────────────────────────────────────────────────┐ │
│  │              Parallel Analysis (asyncio.gather)             │ │
│  │  ┌──────────────┐ ┌──────────────┐ ┌──────────────────────┐ │ │
│  │  │   Layer 1    │ │   Layer 2    │ │      Layer 3         │ │ │
│  │  │  QR/Link     │ │  ML Pattern  │ │  Device Security     │ │ │
│  │  │  Validation  │ │  Detection   │ │  Analysis            │ │ │
│  │  │              │ │  (CatBoost)  │ │                      │ │ │
│  │  └──────────────┘ └──────────────┘ └──────────────────────┘ │ │
│  └─────────────────────────────────────────────────────────────┘ │
│                              ↓                                   │
│              Weighted Score Calculation → Decision               │
└─────────────────────────────────────────────────────────────────┘
         │                                              │
         ↓                                              ↓
   ┌──────────┐                                  ┌───────────┐
   │PostgreSQL│                                  │   Redis   │
   │(History) │                                  │ (Cache)   │
   └──────────┘                                  └───────────┘
```

## 📁 Project Structure

```
upi-fraud-detection/
├── app.py                 # Main FastAPI application
├── config.py              # Configuration management
├── models.py              # Pydantic request/response models
├── database.py            # SQLAlchemy ORM models
├── redis_client.py        # Redis caching client
├── layers/
│   ├── __init__.py
│   ├── qr_validation.py   # Layer 1: QR/Link validation
│   ├── pattern_detection.py # Layer 2: ML pattern analysis
│   └── device_security.py # Layer 3: Device security
├── train_model.py         # Script to train ML model
├── test_client.py         # API test client
├── requirements.txt       # Python dependencies
├── Dockerfile             # Container definition
├── docker-compose.yml     # Multi-container setup
├── .env.example           # Environment variables template
└── README.md              # This file
```

## 🛠️ Quick Start

### Option 1: Docker (Recommended)

```bash
# Clone and navigate
cd upi-fraud-detection

# Copy environment file
cp .env.example .env

# Train ML model (optional - uses mock if not present)
python train_model.py

# Start all services
docker-compose up -d

# Check logs
docker-compose logs -f api

# Test the API
python test_client.py
```

### Option 2: Local Development

```bash
# Create virtual environment
python -m venv venv
source venv/bin/activate  # or venv\Scripts\activate on Windows

# Install dependencies
pip install -r requirements.txt

# Start PostgreSQL and Redis (use Docker or local installations)
docker run -d --name postgres -e POSTGRES_PASSWORD=postgres -p 5432:5432 postgres:15
docker run -d --name redis -p 6379:6379 redis:7

# Copy and configure environment
cp .env.example .env

# Train ML model
python train_model.py

# Run the API
uvicorn app:app --reload --host 0.0.0.0 --port 8000
```

## 📡 API Endpoints

### Health Check
```bash
GET /health
```

### Analyze Transaction
```bash
POST /analyze_transaction
Content-Type: application/json

{
  "transaction_id": "TXN123456789",
  "user_id": "USER001",
  "amount": 5000.00,
  "payee_vpa": "merchant@oksbi",
  "payee_name": "ABC Store",
  "transaction_type": "p2m",
  "qr_data": {
    "raw_data": "upi://pay?pa=merchant@oksbi&pn=ABC%20Store&am=5000",
    "scan_timestamp": "2026-01-06T10:30:00Z"
  },
  "device_info": {
    "device_id": "DEV123",
    "device_model": "Samsung Galaxy S21",
    "os_version": "Android 13",
    "app_version": "5.2.1",
    "is_emulator": false,
    "ip_address": "192.168.1.100",
    "network_type": "wifi",
    "latitude": 28.6139,
    "longitude": 77.2090,
    "device_fingerprint": "abc123hash"
  }
}
```

### Response
```json
{
  "transaction_id": "TXN123456789",
  "risk_score": 0.25,
  "decision": "approve",
  "details": {
    "qr_validation": {
      "score": 0.1,
      "confidence": 0.95,
      "flags": [],
      "details": {"merchant_verified": true}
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
      "details": {"fingerprint_match": true}
    },
    "processing_time_ms": 87.5
  },
  "recommendations": []
}
```

## ⚙️ Configuration

| Variable | Default | Description |
|----------|---------|-------------|
| `DATABASE_URL` | postgresql+asyncpg://... | PostgreSQL connection string |
| `REDIS_HOST` | localhost | Redis host |
| `REDIS_PORT` | 6379 | Redis port |
| `QR_SCORE_WEIGHT` | 0.25 | Weight for QR validation score |
| `ML_SCORE_WEIGHT` | 0.50 | Weight for ML pattern score |
| `DEVICE_SCORE_WEIGHT` | 0.25 | Weight for device security score |
| `APPROVE_THRESHOLD` | 0.3 | Max score to approve |
| `VERIFY_THRESHOLD` | 0.6 | Max score to verify (above = block) |
| `TARGET_LATENCY_MS` | 250 | Target response time |

## 🧪 Testing

```bash
# Run test client
python test_client.py

# Or use curl
curl -X POST http://localhost:8000/analyze_transaction \
  -H "Content-Type: application/json" \
  -d '{"transaction_id":"TEST001","user_id":"U1","amount":1000,"payee_vpa":"test@upi","device_info":{"device_id":"D1","device_model":"Test","os_version":"13","app_version":"5.0","is_emulator":false,"ip_address":"192.168.1.1","network_type":"wifi","device_fingerprint":"hash123"}}'
```

## 📊 Risk Flags

### QR Validation Flags
- `blacklisted_vpa` - Payee VPA is on fraud blacklist
- `phishing_pattern_detected` - Suspicious phishing keywords
- `vpa_mismatch` - QR VPA doesn't match transaction
- `amount_mismatch` - QR amount doesn't match
- `qr_decode_failed` - QR image couldn't be decoded
- `multiple_qr_detected` - Overlay attack detected

### Pattern Detection Flags
- `amount_deviation_high` - Unusual transaction amount
- `night_transaction` - Transaction during unusual hours
- `new_merchant` - First transaction with this payee
- `rapid_transactions` - High transaction velocity
- `unfamiliar_device` - Device not previously seen

### Device Security Flags
- `emulator_flagged` - Running on emulator
- `root_indicator` - Device may be rooted
- `vpn_detected` - VPN connection detected
- `datacenter_ip` - Connection from datacenter
- `new_device_for_user` - New device for this user

## 🔧 Tech Stack

- **Framework**: FastAPI + Uvicorn
- **Database**: PostgreSQL (asyncpg + SQLAlchemy)
- **Cache**: Redis (redis-py async)
- **ML**: CatBoost with SMOTE balancing
- **Image Processing**: OpenCV + pyzbar
- **Validation**: Pydantic v2

## 📝 License

MIT License - Built for Mastek Hackathon 2026
