const bcrypt = require('bcryptjs');

// Your bcrypt hash for PIN 889922
const HASHED_PIN = '$2a$12$pJZ3XNt79e0tG7b5QU0hZuQsxFfntrE81glPq1FI/PqFhcZubSHfe';

const attempts = {};

module.exports = async (req, res) => {
    // Allow your HTML app to call this API from anywhere
    res.setHeader('Access-Control-Allow-Origin', '*');
    res.setHeader('Access-Control-Allow-Methods', 'POST, OPTIONS');
    res.setHeader('Access-Control-Allow-Headers', 'Content-Type');

    if (req.method === 'OPTIONS') return res.status(200).end();
    if (req.method !== 'POST') {
        return res.status(405).json({ verified: false, msg: 'Method not allowed' });
    }

    const { pin } = req.body || {};
    const ip = req.headers['x-forwarded-for'] || 'unknown';

    // Must be exactly 6 digits
    if (!pin || pin.length !== 6 || !/^\d{6}$/.test(pin)) {
        return res.status(400).json({ verified: false, msg: 'Enter a valid 6-digit PIN' });
    }

    // Simple rate limit (max 5 tries per 10 mins)
    const now = Date.now();
    if (!attempts[ip]) attempts[ip] = { count: 0, first: now };
    if (now - attempts[ip].first > 10 * 60 * 1000) {
        attempts[ip] = { count: 0, first: now };
    }
    if (attempts[ip].count >= 5) {
        return res.status(429).json({ verified: false, msg: 'Too many attempts. Try again later.' });
    }
    attempts[ip].count++;

    // Check pin against hash
    const isMatch = await bcrypt.compare(pin, HASHED_PIN);

    if (isMatch) {
        attempts[ip].count = 0;
        return res.status(200).json({ verified: true, msg: 'PIN Verified Successfully' });
    } else {
        return res.status(401).json({ verified: false, msg: 'Incorrect PIN' });
    }
};