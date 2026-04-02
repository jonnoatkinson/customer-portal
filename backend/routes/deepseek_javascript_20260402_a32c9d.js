const express = require('express');
const pool = require('../db/pool');
const { authenticateCustomer } = require('../middleware/auth');
const router = express.Router();

// Get customer dashboard data
router.get('/dashboard', authenticateCustomer, async (req, res) => {
    try {
        const result = await pool.query(
            'SELECT name, surname, customer_id, email FROM customers WHERE id = $1',
            [req.user.id]
        );
        
        const secureResult = await pool.query(
            'SELECT secure_text FROM secure_fields WHERE customer_id = $1',
            [req.user.id]
        );
        
        res.json({
            customer: result.rows[0],
            secure_text: secureResult.rows[0]?.secure_text || ''
        });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Failed to load dashboard' });
    }
});

// Save secure field
router.post('/secure-field', authenticateCustomer, async (req, res) => {
    const { secure_text } = req.body;
    const customerId = req.user.id;
    
    try {
        await pool.query(
            `INSERT INTO secure_fields (customer_id, secure_text, updated_at) 
             VALUES ($1, $2, NOW())
             ON CONFLICT (customer_id) 
             DO UPDATE SET secure_text = $2, updated_at = NOW()`,
            [customerId, secure_text]
        );
        
        res.json({ success: true, message: 'Secure field saved successfully' });
    } catch (error) {
        console.error(error);
        res.status(500).json({ error: 'Failed to save secure field' });
    }
});

module.exports = router;