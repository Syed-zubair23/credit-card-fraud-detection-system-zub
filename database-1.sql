-- ============================================
-- CREDIT CARD FRAUD DETECTION SYSTEM
-- Database Schema (SQLite / MySQL compatible)
-- ============================================

-- Users Table (Card Holders)
CREATE TABLE IF NOT EXISTS users (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    name VARCHAR(100) NOT NULL,
    email VARCHAR(150) UNIQUE NOT NULL,
    phone VARCHAR(20),
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
);

-- Credit Cards Table
CREATE TABLE IF NOT EXISTS credit_cards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    user_id INTEGER NOT NULL,
    card_number VARCHAR(16) NOT NULL,
    card_holder_name VARCHAR(100) NOT NULL,
    expiry_date VARCHAR(7) NOT NULL,
    card_type VARCHAR(20) DEFAULT 'VISA',  -- VISA, MASTERCARD, etc.
    credit_limit DECIMAL(12,2) DEFAULT 50000.00,
    is_active BOOLEAN DEFAULT 1,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Transactions Table
CREATE TABLE IF NOT EXISTS transactions (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id INTEGER NOT NULL,
    transaction_id VARCHAR(50) UNIQUE NOT NULL,
    amount DECIMAL(12,2) NOT NULL,
    merchant_name VARCHAR(150),
    merchant_category VARCHAR(100),
    location_city VARCHAR(100),
    location_country VARCHAR(100),
    transaction_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    ip_address VARCHAR(45),
    device_type VARCHAR(50),
    is_online BOOLEAN DEFAULT 0,
    FOREIGN KEY (card_id) REFERENCES credit_cards(id)
);

-- Fraud Analysis Results Table
CREATE TABLE IF NOT EXISTS fraud_analysis (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    transaction_id INTEGER NOT NULL,
    fraud_score DECIMAL(5,4) NOT NULL,           -- 0.0000 to 1.0000
    risk_level VARCHAR(20) NOT NULL,              -- LOW, MEDIUM, HIGH, CRITICAL
    is_fraud BOOLEAN DEFAULT 0,
    flags TEXT,                                   -- JSON string of red flags
    analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    reviewed_by VARCHAR(100) DEFAULT 'SYSTEM',
    FOREIGN KEY (transaction_id) REFERENCES transactions(id)
);

-- Alerts Table
CREATE TABLE IF NOT EXISTS alerts (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    transaction_id INTEGER NOT NULL,
    user_id INTEGER NOT NULL,
    alert_type VARCHAR(50) NOT NULL,             -- FRAUD_DETECTED, SUSPICIOUS, BLOCKED
    message TEXT,
    is_resolved BOOLEAN DEFAULT 0,
    created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    FOREIGN KEY (transaction_id) REFERENCES transactions(id),
    FOREIGN KEY (user_id) REFERENCES users(id)
);

-- Blocked Cards Table
CREATE TABLE IF NOT EXISTS blocked_cards (
    id INTEGER PRIMARY KEY AUTOINCREMENT,
    card_id INTEGER NOT NULL,
    reason TEXT,
    blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
    blocked_by VARCHAR(100) DEFAULT 'SYSTEM',
    FOREIGN KEY (card_id) REFERENCES credit_cards(id)
);

-- ============================================
-- SAMPLE DATA
-- ============================================

INSERT INTO users (name, email, phone) VALUES
('Rahul Sharma', 'rahul@example.com', '9876543210'),
('Priya Singh', 'priya@example.com', '9123456789'),
('Amit Kumar', 'amit@example.com', '9001234567');

INSERT INTO credit_cards (user_id, card_number, card_holder_name, expiry_date, card_type, credit_limit) VALUES
(1, '4111111111111111', 'RAHUL SHARMA', '12/27', 'VISA', 100000.00),
(2, '5500005555555559', 'PRIYA SINGH', '06/26', 'MASTERCARD', 75000.00),
(3, '4012888888881881', 'AMIT KUMAR', '09/28', 'VISA', 50000.00);
