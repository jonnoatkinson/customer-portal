const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const speakeasy = require('speakeasy');
const QRCode = require('qrcode');
const pool = require('../db/pool');
const { authenticateAgent } = require('../middleware/agentAuth');
const router = express.Router();

// Agent Login (first step - returns MFA required)
router.post('/login', async (req, res) => {
    const { email, password } = req.body;
    
    try {
        const result = await pool.query(
            'SELECT id, email, password_hash, mfa_secret FROM agents WHERE email = $1',
            [email]
        );
        
        if (result.rows.length === 0) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        const agent = result.rows[0];
        const validPassword = await bcrypt.compare(password, agent.password_hash);
        
        if (!validPassword) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        // Generate temporary token for MFA verification
        const tempToken = jwt.sign(
            { id: agent.id, email: agent.email, role: 'agent', mfa_pending: true },
            process.env.JWT_SECRET,
            { expiresIn: '5m' }
        );
        
        res.json({ requires_mfa: true, temp_token: tempToken });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Login failed' });
    }
});

// Verify MFA and get full token
router.post('/verify-mfa', async (req, res) => {
    const { temp_token, mfa_code } = req.body;
    
    try {
        const decoded = jwt.verify(temp_token, process.env.JWT_SECRET);
        
        if (!decoded.mfa_pending) {
            return res.status(400).json({ error: 'Invalid MFA session' });
        }
        
        const result = await pool.query(
            'SELECT mfa_secret FROM agents WHERE id = $1',
            [decoded.id]
        );
        
        const verified = speakeasy.totp.verify({
            secret: result.rows[0].mfa_secret,
            encoding: 'base32',
            token: mfa_code,
            window: 1
        });
        
        if (!verified) {
            return res.status(401).json({ error: 'Invalid MFA code' });
        }
        
        const fullToken = jwt.sign(
            { id: decoded.id, email: decoded.email, role: 'agent', mfa_verified: true },
            process.env.JWT_SECRET,
            { expiresIn: '4h' }
        );
        
        res.json({ token: fullToken });
    } catch (error) {
        console.error(error);
        res.status(401).json({ error: 'MFA verification failed' });
    }
});

// Search customers (by any field)
router.get('/search', authenticateAgent, async (req, res) => {
    const { q, field } = req.query;
    
    if (!q || q.trim() === '') {
        return res.status(400).json({ error: 'Search term required' });
    }
    
    const allowedFields = ['name', 'surname', 'customer_id', 'email', 'contact_no', 'address'];
    const searchField = allowedFields.includes(field) ? field : 'name';
    
    try {
        const query = `
            SELECT id, name, surname, customer_id, address, contact_no, email, created_at
            FROM customers
            WHERE ${searchField} ILIKE $1
            ORDER BY created_at DESC
            LIMIT 100
        `;
        
        const result = await pool.query(query, [`%${q}%`]);
        res.json(result.rows);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Search failed' });
    }
});

// Get customer details (without secure field)
router.get('/customer/:id', authenticateAgent, async (req, res) => {
    const { id } = req.params;
    
    try {
        const result = await pool.query(
            `SELECT id, name, surname, customer_id, address, contact_no, email, created_at 
             FROM customers WHERE id = $1`,
            [id]
        );
        
        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Customer not found' });
        }
        
        res.json(result.rows[0]);
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Failed to load customer' });
    }
});

// Retrieve secure field (special API)
router.post('/secure-field/:customerId', authenticateAgent, async (req, res) => {
    const { customerId } = req.params;
    
    try {
        // Log audit trail
        await pool.query(
            'INSERT INTO audit_logs (agent_id, customer_id, action) VALUES ($1, $2, $3)',
            [req.agent.id, customerId, 'retrieved_secure_field']
        );
        
        const result = await pool.query(
            'SELECT secure_text FROM secure_fields WHERE customer_id = $1',
            [customerId]
        );
        
        const secureText = result.rows[0]?.secure_text || null;
        
        res.json({ 
            secure_text: secureText,
            message: secureText ? 'Secure field retrieved' : 'No secure field found'
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Failed to retrieve secure field' });
    }
});

// Setup MFA for new agent (admin only - can be expanded)
router.post('/setup-mfa', async (req, res) => {
    const { email, password } = req.body;
    
    try {
        const secret = speakeasy.generateSecret({ length: 20, name: `CustomerPortal:${email}` });
        const hashedPassword = await bcrypt.hash(password, 10);
        
        // Check if agent exists
        const existing = await pool.query('SELECT id FROM agents WHERE email = $1', [email]);
        
        if (existing.rows.length > 0) {
            return res.status(400).json({ error: 'Agent already exists' });
        }
        
        await pool.query(
            'INSERT INTO agents (email, password_hash, mfa_secret) VALUES ($1, $2, $3)',
            [email, hashedPassword, secret.base32]
        );
        
        const qrCodeDataUrl = await QRCode.toDataURL(secret.otpauth_url);
        
        res.json({ 
            message: 'Agent created successfully',
            qr_code: qrCodeDataUrl,
            secret: secret.base32
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Failed to setup agent' });
    }
});

module.exports = router;