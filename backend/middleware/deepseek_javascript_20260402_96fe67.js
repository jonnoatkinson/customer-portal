const jwt = require('jsonwebtoken');

const authenticateAgent = (req, res, next) => {
    const token = req.headers.authorization?.split(' ')[1];
    
    if (!token) {
        return res.status(401).json({ error: 'Access denied. No token provided.' });
    }
    
    try {
        const decoded = jwt.verify(token, process.env.JWT_SECRET);
        if (decoded.role !== 'agent') {
            return res.status(403).json({ error: 'Access denied. Not an agent.' });
        }
        if (!decoded.mfa_verified) {
            return res.status(403).json({ error: 'MFA verification required.' });
        }
        req.agent = decoded;
        next();
    } catch (error) {
        res.status(401).json({ error: 'Invalid token.' });
    }
};

module.exports = { authenticateAgent };