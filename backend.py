# ============================================
# CREDIT CARD FRAUD DETECTION SYSTEM
# Backend - Python Flask
# ============================================
# Install: pip install flask flask-cors sqlite3
# Run:     python backend.py
# ============================================

from flask import Flask, request, jsonify
from flask_cors import CORS
import sqlite3
import random
import string
import json
import re
from datetime import datetime, timedelta

app = Flask(__name__)
CORS(app)

DB_PATH = "fraud_detection.db"


# ─────────────────────────────────────────────
# DATABASE HELPER
# ─────────────────────────────────────────────

def get_db():
    conn = sqlite3.connect(DB_PATH)
    conn.row_factory = sqlite3.Row
    return conn


def init_db():
    """Initialize DB with schema"""
    conn = get_db()
    cursor = conn.cursor()

    cursor.executescript("""
        CREATE TABLE IF NOT EXISTS users (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            name VARCHAR(100) NOT NULL,
            email VARCHAR(150) UNIQUE NOT NULL,
            phone VARCHAR(20),
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP
        );

        CREATE TABLE IF NOT EXISTS credit_cards (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            user_id INTEGER NOT NULL,
            card_number VARCHAR(16) NOT NULL,
            card_holder_name VARCHAR(100) NOT NULL,
            expiry_date VARCHAR(7) NOT NULL,
            card_type VARCHAR(20) DEFAULT 'VISA',
            credit_limit REAL DEFAULT 50000.00,
            is_active INTEGER DEFAULT 1,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS transactions (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            card_id INTEGER NOT NULL,
            transaction_id VARCHAR(50) UNIQUE NOT NULL,
            amount REAL NOT NULL,
            merchant_name VARCHAR(150),
            merchant_category VARCHAR(100),
            location_city VARCHAR(100),
            location_country VARCHAR(100),
            transaction_time TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            ip_address VARCHAR(45),
            device_type VARCHAR(50),
            is_online INTEGER DEFAULT 0,
            FOREIGN KEY (card_id) REFERENCES credit_cards(id)
        );

        CREATE TABLE IF NOT EXISTS fraud_analysis (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id INTEGER NOT NULL,
            fraud_score REAL NOT NULL,
            risk_level VARCHAR(20) NOT NULL,
            is_fraud INTEGER DEFAULT 0,
            flags TEXT,
            analyzed_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            reviewed_by VARCHAR(100) DEFAULT 'SYSTEM',
            FOREIGN KEY (transaction_id) REFERENCES transactions(id)
        );

        CREATE TABLE IF NOT EXISTS alerts (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            transaction_id INTEGER NOT NULL,
            user_id INTEGER NOT NULL,
            alert_type VARCHAR(50) NOT NULL,
            message TEXT,
            is_resolved INTEGER DEFAULT 0,
            created_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            FOREIGN KEY (transaction_id) REFERENCES transactions(id),
            FOREIGN KEY (user_id) REFERENCES users(id)
        );

        CREATE TABLE IF NOT EXISTS blocked_cards (
            id INTEGER PRIMARY KEY AUTOINCREMENT,
            card_id INTEGER NOT NULL,
            reason TEXT,
            blocked_at TIMESTAMP DEFAULT CURRENT_TIMESTAMP,
            blocked_by VARCHAR(100) DEFAULT 'SYSTEM',
            FOREIGN KEY (card_id) REFERENCES credit_cards(id)
        );
    """)

    # Insert sample data if empty
    cursor.execute("SELECT COUNT(*) FROM users")
    if cursor.fetchone()[0] == 0:
        cursor.executescript("""
            INSERT INTO users (name, email, phone) VALUES
            ('Rahul Sharma', 'rahul@example.com', '9876543210'),
            ('Priya Singh', 'priya@example.com', '9123456789'),
            ('Amit Kumar', 'amit@example.com', '9001234567');

            INSERT INTO credit_cards (user_id, card_number, card_holder_name, expiry_date, card_type, credit_limit) VALUES
            (1, '4111111111111111', 'RAHUL SHARMA', '12/27', 'VISA', 100000.00),
            (2, '5500005555555559', 'PRIYA SINGH', '06/26', 'MASTERCARD', 75000.00),
            (3, '4012888888881881', 'AMIT KUMAR', '09/28', 'VISA', 50000.00);
        """)

    conn.commit()
    conn.close()
    print("✅ Database initialized successfully.")


# ─────────────────────────────────────────────
# FRAUD DETECTION ENGINE
# ─────────────────────────────────────────────

def analyze_fraud(transaction_data, card_id):
    """
    Rule-based fraud detection engine.
    Returns: fraud_score (0-1), risk_level, flags list
    """
    score = 0.0
    flags = []

    conn = get_db()
    cursor = conn.cursor()

    amount = float(transaction_data.get("amount", 0))
    location_country = transaction_data.get("location_country", "India")
    is_online = transaction_data.get("is_online", False)
    merchant_category = transaction_data.get("merchant_category", "")

    # ── Rule 1: Very high amount
    if amount > 50000:
        score += 0.3
        flags.append("HIGH_AMOUNT: Transaction above ₹50,000")
    elif amount > 20000:
        score += 0.1
        flags.append("MEDIUM_AMOUNT: Transaction above ₹20,000")

    # ── Rule 2: International transaction
    if location_country.lower() not in ["india", "in"]:
        score += 0.25
        flags.append(f"INTERNATIONAL_TXN: Transaction from {location_country}")

    # ── Rule 3: Multiple transactions in short time (velocity check)
    cursor.execute("""
        SELECT COUNT(*) FROM transactions
        WHERE card_id = ?
        AND transaction_time >= datetime('now', '-1 hour')
    """, (card_id,))
    recent_count = cursor.fetchone()[0]

    if recent_count >= 5:
        score += 0.35
        flags.append(f"HIGH_VELOCITY: {recent_count} transactions in last 1 hour")
    elif recent_count >= 3:
        score += 0.15
        flags.append(f"MEDIUM_VELOCITY: {recent_count} transactions in last 1 hour")

    # ── Rule 4: Suspicious merchant category
    suspicious_categories = ["gambling", "crypto", "adult", "forex"]
    if any(cat in merchant_category.lower() for cat in suspicious_categories):
        score += 0.2
        flags.append(f"SUSPICIOUS_MERCHANT: Category '{merchant_category}' is high-risk")

    # ── Rule 5: Online transaction late at night
    current_hour = datetime.now().hour
    if is_online and (current_hour >= 1 and current_hour <= 5):
        score += 0.15
        flags.append("ODD_HOUR_ONLINE: Online transaction between 1AM-5AM")

    # ── Rule 6: Card is already in blocked list
    cursor.execute("SELECT id FROM blocked_cards WHERE card_id = ?", (card_id,))
    if cursor.fetchone():
        score = 1.0
        flags.append("CARD_BLOCKED: This card is already blocked")

    # ── Rule 7: Transaction amount > credit limit
    cursor.execute("SELECT credit_limit FROM credit_cards WHERE id = ?", (card_id,))
    card = cursor.fetchone()
    if card and amount > card["credit_limit"]:
        score += 0.4
        flags.append("EXCEEDS_LIMIT: Amount exceeds card credit limit")

    conn.close()

    # Cap score at 1.0
    score = min(round(score, 4), 1.0)

    # Determine risk level
    if score >= 0.75:
        risk_level = "CRITICAL"
    elif score >= 0.50:
        risk_level = "HIGH"
    elif score >= 0.25:
        risk_level = "MEDIUM"
    else:
        risk_level = "LOW"

    return score, risk_level, flags


def generate_transaction_id():
    return "TXN" + "".join(random.choices(string.ascii_uppercase + string.digits, k=12))


# ─────────────────────────────────────────────
# ROUTES
# ─────────────────────────────────────────────

# ── Health Check
@app.route("/", methods=["GET"])
def home():
    return jsonify({"status": "running", "system": "Credit Card Fraud Detection API", "version": "1.0"})


# ── POST: Add New Transaction + Auto Fraud Check
@app.route("/api/transaction", methods=["POST"])
def add_transaction():
    data = request.get_json()

    required = ["card_id", "amount", "merchant_name"]
    for field in required:
        if field not in data:
            return jsonify({"error": f"Missing field: {field}"}), 400

    card_id = data["card_id"]
    amount = float(data["amount"])

    # Validate card exists and is active
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT * FROM credit_cards WHERE id = ? AND is_active = 1", (card_id,))
    card = cursor.fetchone()
    if not card:
        conn.close()
        return jsonify({"error": "Card not found or inactive"}), 404

    # Insert transaction
    txn_id = generate_transaction_id()
    cursor.execute("""
        INSERT INTO transactions
        (card_id, transaction_id, amount, merchant_name, merchant_category,
         location_city, location_country, ip_address, device_type, is_online)
        VALUES (?, ?, ?, ?, ?, ?, ?, ?, ?, ?)
    """, (
        card_id, txn_id, amount,
        data.get("merchant_name", "Unknown"),
        data.get("merchant_category", "General"),
        data.get("location_city", "Unknown"),
        data.get("location_country", "India"),
        data.get("ip_address", "0.0.0.0"),
        data.get("device_type", "Unknown"),
        int(data.get("is_online", False))
    ))

    transaction_db_id = cursor.lastrowid
    conn.commit()

    # Run fraud detection
    fraud_score, risk_level, flags = analyze_fraud(data, card_id)
    is_fraud = 1 if risk_level in ["HIGH", "CRITICAL"] else 0

    cursor.execute("""
        INSERT INTO fraud_analysis
        (transaction_id, fraud_score, risk_level, is_fraud, flags)
        VALUES (?, ?, ?, ?, ?)
    """, (transaction_db_id, fraud_score, risk_level, is_fraud, json.dumps(flags)))

    conn.commit()

    # Auto-block card if CRITICAL
    if risk_level == "CRITICAL":
        cursor.execute("UPDATE credit_cards SET is_active = 0 WHERE id = ?", (card_id,))
        cursor.execute("""
            INSERT INTO blocked_cards (card_id, reason, blocked_by)
            VALUES (?, ?, ?)
        """, (card_id, "Auto-blocked: CRITICAL fraud score", "SYSTEM"))
        conn.commit()

    # Create alert for HIGH or CRITICAL
    if is_fraud:
        cursor.execute("SELECT user_id FROM credit_cards WHERE id = ?", (card_id,))
        user_row = cursor.fetchone()
        if user_row:
            alert_msg = f"Suspicious transaction of ₹{amount} at {data.get('merchant_name')}. Score: {fraud_score}"
            cursor.execute("""
                INSERT INTO alerts (transaction_id, user_id, alert_type, message)
                VALUES (?, ?, ?, ?)
            """, (transaction_db_id, user_row["user_id"],
                  "FRAUD_DETECTED" if risk_level == "CRITICAL" else "SUSPICIOUS",
                  alert_msg))
            conn.commit()

    conn.close()

    return jsonify({
        "success": True,
        "transaction_id": txn_id,
        "fraud_score": fraud_score,
        "risk_level": risk_level,
        "is_fraud": bool(is_fraud),
        "flags": flags,
        "card_auto_blocked": risk_level == "CRITICAL"
    }), 201


# ── GET: All Transactions
@app.route("/api/transactions", methods=["GET"])
def get_transactions():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT t.*, fa.fraud_score, fa.risk_level, fa.is_fraud, fa.flags,
               c.card_number, u.name AS user_name
        FROM transactions t
        LEFT JOIN fraud_analysis fa ON fa.transaction_id = t.id
        LEFT JOIN credit_cards c ON c.id = t.card_id
        LEFT JOIN users u ON u.id = c.user_id
        ORDER BY t.transaction_time DESC
        LIMIT 100
    """)
    rows = cursor.fetchall()
    conn.close()

    return jsonify([dict(r) for r in rows])


# ── GET: Dashboard Stats
@app.route("/api/dashboard", methods=["GET"])
def dashboard():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT COUNT(*) AS total FROM transactions")
    total_txns = cursor.fetchone()["total"]

    cursor.execute("SELECT COUNT(*) AS total FROM fraud_analysis WHERE is_fraud = 1")
    fraud_txns = cursor.fetchone()["total"]

    cursor.execute("SELECT SUM(amount) AS total FROM transactions")
    total_amount = cursor.fetchone()["total"] or 0

    cursor.execute("SELECT COUNT(*) AS total FROM alerts WHERE is_resolved = 0")
    unresolved_alerts = cursor.fetchone()["total"]

    cursor.execute("SELECT COUNT(*) AS total FROM blocked_cards")
    blocked_cards = cursor.fetchone()["total"]

    cursor.execute("""
        SELECT risk_level, COUNT(*) AS count
        FROM fraud_analysis
        GROUP BY risk_level
    """)
    risk_breakdown = {row["risk_level"]: row["count"] for row in cursor.fetchall()}

    conn.close()

    return jsonify({
        "total_transactions": total_txns,
        "fraud_transactions": fraud_txns,
        "fraud_rate": round((fraud_txns / total_txns * 100), 2) if total_txns else 0,
        "total_amount_processed": round(total_amount, 2),
        "unresolved_alerts": unresolved_alerts,
        "blocked_cards": blocked_cards,
        "risk_breakdown": risk_breakdown
    })


# ── GET: All Alerts
@app.route("/api/alerts", methods=["GET"])
def get_alerts():
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("""
        SELECT a.*, u.name AS user_name, u.email,
               t.amount, t.merchant_name, t.transaction_id AS txn_ref
        FROM alerts a
        JOIN users u ON u.id = a.user_id
        JOIN transactions t ON t.id = a.transaction_id
        ORDER BY a.created_at DESC
    """)
    rows = cursor.fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


# ── PATCH: Resolve Alert
@app.route("/api/alerts/<int:alert_id>/resolve", methods=["PATCH"])
def resolve_alert(alert_id):
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("UPDATE alerts SET is_resolved = 1 WHERE id = ?", (alert_id,))
    conn.commit()
    conn.close()
    return jsonify({"success": True, "message": f"Alert {alert_id} resolved."})


# ── POST: Block a Card manually
@app.route("/api/cards/<int:card_id>/block", methods=["POST"])
def block_card(card_id):
    data = request.get_json() or {}
    reason = data.get("reason", "Manually blocked by admin")

    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("SELECT id FROM credit_cards WHERE id = ?", (card_id,))
    if not cursor.fetchone():
        conn.close()
        return jsonify({"error": "Card not found"}), 404

    cursor.execute("UPDATE credit_cards SET is_active = 0 WHERE id = ?", (card_id,))
    cursor.execute("""
        INSERT INTO blocked_cards (card_id, reason, blocked_by)
        VALUES (?, ?, ?)
    """, (card_id, reason, "ADMIN"))
    conn.commit()
    conn.close()

    return jsonify({"success": True, "message": f"Card {card_id} blocked successfully."})


# ── POST: Unblock a Card
@app.route("/api/cards/<int:card_id>/unblock", methods=["POST"])
def unblock_card(card_id):
    conn = get_db()
    cursor = conn.cursor()

    cursor.execute("UPDATE credit_cards SET is_active = 1 WHERE id = ?", (card_id,))
    cursor.execute("DELETE FROM blocked_cards WHERE card_id = ?", (card_id,))
    conn.commit()
    conn.close()

    return jsonify({"success": True, "message": f"Card {card_id} unblocked."})


# ── GET: All Users
@app.route("/api/users", methods=["GET"])
def get_users():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("SELECT * FROM users ORDER BY created_at DESC")
    rows = cursor.fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


# ── POST: Add User
@app.route("/api/users", methods=["POST"])
def add_user():
    data = request.get_json()
    if not data.get("name") or not data.get("email"):
        return jsonify({"error": "name and email are required"}), 400

    conn = get_db()
    cursor = conn.cursor()
    try:
        cursor.execute("""
            INSERT INTO users (name, email, phone)
            VALUES (?, ?, ?)
        """, (data["name"], data["email"], data.get("phone", "")))
        conn.commit()
        user_id = cursor.lastrowid
    except sqlite3.IntegrityError:
        conn.close()
        return jsonify({"error": "Email already exists"}), 409

    conn.close()
    return jsonify({"success": True, "user_id": user_id}), 201


# ── GET: All Cards
@app.route("/api/cards", methods=["GET"])
def get_cards():
    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        SELECT c.*, u.name AS user_name,
               CASE WHEN b.id IS NOT NULL THEN 1 ELSE 0 END AS is_blocked
        FROM credit_cards c
        JOIN users u ON u.id = c.user_id
        LEFT JOIN blocked_cards b ON b.card_id = c.id
        ORDER BY c.created_at DESC
    """)
    rows = cursor.fetchall()
    conn.close()
    return jsonify([dict(r) for r in rows])


# ── POST: Add Card
@app.route("/api/cards", methods=["POST"])
def add_card():
    data = request.get_json()
    required = ["user_id", "card_number", "card_holder_name", "expiry_date"]
    for field in required:
        if field not in data:
            return jsonify({"error": f"Missing field: {field}"}), 400

    conn = get_db()
    cursor = conn.cursor()
    cursor.execute("""
        INSERT INTO credit_cards (user_id, card_number, card_holder_name, expiry_date, card_type, credit_limit)
        VALUES (?, ?, ?, ?, ?, ?)
    """, (
        data["user_id"],
        data["card_number"],
        data["card_holder_name"],
        data["expiry_date"],
        data.get("card_type", "VISA"),
        float(data.get("credit_limit", 50000))
    ))
    conn.commit()
    card_id = cursor.lastrowid
    conn.close()
    return jsonify({"success": True, "card_id": card_id}), 201


# ─────────────────────────────────────────────
# START SERVER
# ─────────────────────────────────────────────

if __name__ == "__main__":
    init_db()
    print("🚀 Server running on http://localhost:5000")
    print("📋 Endpoints:")
    print("   GET  /api/dashboard")
    print("   GET  /api/transactions")
    print("   POST /api/transaction")
    print("   GET  /api/alerts")
    print("   GET  /api/users")
    print("   GET  /api/cards")
    app.run(debug=True, port=5000)
