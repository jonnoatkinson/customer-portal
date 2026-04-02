-- Create database (run manually: CREATE DATABASE customer_portal;)
-- Then connect to it and run:

-- Customers table
CREATE TABLE IF NOT EXISTS customers (
    id SERIAL PRIMARY KEY,
    name VARCHAR(100) NOT NULL,
    surname VARCHAR(100) NOT NULL,
    customer_id VARCHAR(50) UNIQUE NOT NULL,
    address TEXT NOT NULL,
    contact_no VARCHAR(20) NOT NULL,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    reset_token TEXT,
    reset_expires TIMESTAMP,
    created_at TIMESTAMP DEFAULT NOW()
);

-- Secure fields table
CREATE TABLE IF NOT EXISTS secure_fields (
    id SERIAL PRIMARY KEY,
    customer_id INT UNIQUE REFERENCES customers(id) ON DELETE CASCADE,
    secure_text TEXT,
    updated_at TIMESTAMP DEFAULT NOW()
);

-- Agents table
CREATE TABLE IF NOT EXISTS agents (
    id SERIAL PRIMARY KEY,
    email VARCHAR(255) UNIQUE NOT NULL,
    password_hash TEXT NOT NULL,
    mfa_secret TEXT NOT NULL,
    created_at TIMESTAMP DEFAULT NOW()
);

-- Audit log for secure field access
CREATE TABLE IF NOT EXISTS audit_logs (
    id SERIAL PRIMARY KEY,
    agent_id INT REFERENCES agents(id),
    customer_id INT REFERENCES customers(id),
    action VARCHAR(100),
    timestamp TIMESTAMP DEFAULT NOW()
);

-- Insert default agent (email: agent@example.com, password: Agent123!)
-- Run this after you have bcrypt, or use the registration endpoint