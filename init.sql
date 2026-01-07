-- Initialize UPI Fraud Detection Database
-- This script runs on first container startup

-- Enable UUID extension
CREATE EXTENSION IF NOT EXISTS "uuid-ossp";

-- Create indexes for better query performance
-- (Tables are created by SQLAlchemy ORM)

-- Grant permissions
GRANT ALL PRIVILEGES ON DATABASE upi_fraud_db TO postgres;

-- Insert some mock blacklist data for testing
-- (Optional - for demo purposes)
