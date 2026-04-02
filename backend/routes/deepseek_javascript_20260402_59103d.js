const express = require('express');
const bcrypt = require('bcrypt');
const jwt = require('jsonwebtoken');
const crypto = require('crypto');
const pool = require('../db/pool');
const { sendPasswordResetEmail } = require('../utils/email');
const { body, validationResult } = require('express-validator');
const router = express.Router();

// Customer Registration
router.post('/register', [
    body('name').notEmpty().trim(),
    body('surname').notEmpty().trim(),
    body('customer_id').notEmpty().trim(),
    body('address').notEmpty().trim(),
    body('contact_no').notEmpty().trim(),
    body('email').isEmail().normalizeEmail(),
    body('password').isLength({ min: 6 }),
], async (req, res) => {
    const errors = validationResult(req);
    if (!errors.isEmpty()) {
        return res.status(400).json({ errors: errors.array() });
    }
    
    const { name, surname, customer_id, address, contact_no, email, password } = req.body;
    
    try {
        // Check if email or customer_id exists
        const existing = await pool.query(
            'SELECT id FROM customers WHERE email = $1 OR customer_id = $2',
            [email, customer_id]
        );
        
        if (existing.rows.length > 0) {
            return res.status(400).json({ error: 'Email or Customer ID already exists' });
        }
        
        const hashedPassword = await bcrypt.hash(password, 10);
        
        const result = await pool.query(
            `INSERT INTO customers (name, surname, customer_id, address, contact_no, email, password_hash)
             VALUES ($1, $2, $3, $4, $5, $6, $7) RETURNING id, email, customer_id`,
            [name, surname, customer_id, address, contact_no, email, hashedPassword]
        );
        
        res.status(201).json({ 
            message: 'Registration successful', 
            customer: result.rows[0] 
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Registration failed' });
    }
});

// Customer Login
router.post('/login', async (req, res) => {
    const { email, password } = req.body;
    
    try {
        const result = await pool.query(
            'SELECT id, email, password_hash FROM customers WHERE email = $1',
            [email]
        );
        
        if (result.rows.length === 0) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        const customer = result.rows[0];
        const validPassword = await bcrypt.compare(password, customer.password_hash);
        
        if (!validPassword) {
            return res.status(401).json({ error: 'Invalid credentials' });
        }
        
        const token = jwt.sign(
            { id: customer.id, email: customer.email, role: 'customer' },
            process.env.JWT_SECRET,
            { expiresIn: '24h' }
        );
        
        res.json({ token, customer_id: customer.id });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Login failed' });
    }
});

// Forgot Password
router.post('/forgot-password', async (req, res) => {
    const { email } = req.body;
    
    try {
        const result = await pool.query(
            'SELECT id, email FROM customers WHERE email = $1',
            [email]
        );
        
        if (result.rows.length === 0) {
            return res.status(404).json({ error: 'Email not found' });
        }
        
        const customer = result.rows[0];
        const resetToken = crypto.randomBytes(32).toString('hex');
        const resetExpires = new Date(Date.now() + 3600000); // 1 hour
        
        await pool.query(
            'UPDATE customers SET reset_token = $1, reset_expires = $2 WHERE id = $3',
            [resetToken, resetExpires, customer.id]
        );
        
        const resetLink = `${process.env.FRONTEND_URL}/customer/reset-password.html?token=${resetToken}`;
        await sendPasswordResetEmail(email, resetLink);
        
        res.json({ message: 'Password reset email sent' });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Failed to send reset email' });
    }
});

// Reset Password
router.post('/reset-password', async (req, res) => {
    const { token, newPassword } = req.body;
    
    try {
        const result = await pool.query(
            'SELECT id FROM customers WHERE reset_token = $1 AND reset_expires > NOW()',
            [token]
        );
        
        if (result.rows.length === 0) {
            return res.status(400).json({ error: 'Invalid or expired token' });
        }
        
        const hashedPassword = await bcrypt.hash(newPassword, 10);
        
        await pool.query(
            'UPDATE customers SET password_hash = $1, reset_token = NULL, reset_expires = NULL WHERE id = $2',
            [hashedPassword, result.rows[0].id]
        );
        
        res.json({ message: 'Password reset successful' });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Password reset failed' });
    }
});

module.exports = router;