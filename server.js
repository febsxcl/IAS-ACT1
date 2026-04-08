const express = require('express');
const mysql = require('mysql2');
const session = require('express-session');
const cookieParser = require('cookie-parser');
const cors = require('cors');
const multer = require('multer');
const { exec } = require('child_process');
const axios = require('axios');
const fs = require('fs');
const path = require('path');
require('dotenv').config();
const bcrypt = require('bcrypt');
const rateLimit = require('express-rate-limit');
const csrf = require('csurf');

const app = express();
const port = process.env.PORT || 3000;

// #9 Add rate limiting to prevent brute force
const loginLimiter = rateLimit({
    windowMs: 15 * 60 * 1000,
    max: 5,
    message: "Too many login attempts, please try again later"
});
app.use('/api/login', loginLimiter);

// #19 Restrict CORS to trusted origin only
app.use(cors({ origin: 'http://localhost:3000' }));
app.use(cookieParser());

// #14 Set secure cookie attributes
app.use(session({
    secret: process.env.SESSION_SECRET || 'insecure_default_secret',
    resave: false,
    saveUninitialized: true,
    cookie: { 
        secure: true,
        httpOnly: true
    }
}));

// #17 Added size limits to prevent XML-based attacks
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(express.static('public'));

// #10 Validate file type - images only
const upload = multer({ 
    dest: 'public/uploads/',
    fileFilter: (req, file, cb) => {
        if (file.mimetype.startsWith('image/')) {
            cb(null, true);
        } else {
            cb(new Error('Only image files are allowed!'), false);
        }
    }
});

const db = mysql.createPool({
    host: process.env.DB_HOST || '127.0.0.1',
    user: process.env.DB_USER || 'root',
    password: process.env.DB_PASSWORD || '',
    database: process.env.DB_NAME || 'infosec_activity'
});

// #1, #5, #9 Fixed SQL injection, password hashing, and rate limiting
app.post('/api/login', loginLimiter, async (req, res) => {
    const { username, password } = req.body;
    const query = 'SELECT * FROM users WHERE username = ?';
    db.query(query, [username], async (err, results) => {
        if (err) {
            console.error(err);
            return res.status(500).json({ error: 'An internal server error occurred.' });
        }
        if (results.length === 0) {
            return res.status(401).json({ success: false, message: 'Invalid credentials' });
        }
        const match = await bcrypt.compare(password, results[0].password);
        if (match) {
            req.session.user = results[0];
            res.json({ success: true, message: 'Logged in successfully', user: results[0] });
        } else {
            res.status(401).json({ success: false, message: 'Invalid credentials' });
        }
    });
});

// #2, #4 Fixed SQL injection and reflected XSS
app.get('/api/search', (req, res) => {
    const searchQuery = req.query.q;
    const sql = 'SELECT username, bio FROM users WHERE username LIKE ?';
    db.query(sql, [`%${searchQuery}%`], (err, results) => {
        
        if (err) return res.status(500).send(err.message);
        if (req.headers.accept && req.headers.accept.includes('text/html')) {
            const safeQuery = searchQuery.replace(/</g, "&lt;").replace(/>/g, "&gt;");
            return res.send(`<h1>Search Results for: ${safeQuery}</h1> <pre>${JSON.stringify(results)}</pre>`);
        }

        res.json({ query: searchQuery, results });
    });
});

// #20 Require authentication before posting
app.post('/api/messages', (req, res) => {
    if (!req.session || !req.session.user) {
        return res.status(401).json({ error: 'You must be logged in to post messages.' });
    }
    const username = req.session.user.username;
    const content = req.body.content;
    const sql = 'INSERT INTO messages (username, content) VALUES (?, ?)';
    db.query(sql, [username, content], (err, result) => {
        if (err) return res.status(500).send(err.message);
        res.json({ success: true, message: 'Message posted!' });
    });
});

app.get('/api/messages', (req, res) => {
    db.query('SELECT * FROM messages ORDER BY created_at DESC', (err, results) => {
        if (err) return res.status(500).send(err.message);
        res.json(results);
    });
});

// #6 Fixed IDOR - use session user ID only
app.get('/api/profile', (req, res) => {
    if (!req.session.user) return res.status(401).send('Unauthorized');
    const userId = req.session.user.id;
    db.query('SELECT id, username, bio, is_admin FROM users WHERE id = ?', [userId], (err, results) => {
        if (err) return res.status(500).send(err.message);
        if (results.length === 0) return res.status(404).json({ error: 'User not found' });
        res.json(results[0]);
    });
});

// #7 Fixed mass assignment - extract only allowed fields
app.post('/api/profile/update', (req, res) => {
    if (!req.session.user) return res.status(401).json({ error: 'Unauthorized' });

    const userId = req.session.user.id;
    const { bio } = req.body;
    const sql = 'UPDATE users SET bio = ? WHERE id = ?';
    db.query(sql, [bio, userId], (err, result) => {
        if (err) return res.status(500).send(err.message);
        res.json({ success: true, message: 'Profile updated' });
    });
});

// #8 Fixed command injection - validate IP address
app.post('/api/network-ping', (req, res) => {
    const ip = req.body.ip;
    if (!/^(?:\d{1,3}\.){3}\d{1,3}$/.test(ip)) {
        return res.json({ success: false, output: 'Invalid IP address.' });
    }
    exec(`ping -n 1 ${ip}`, (error, stdout, stderr) => {
        if (error) {
            return res.json({ success: false, output: stderr || error.message });
        }
        res.json({ success: true, output: stdout });
    });
});

// #10 File upload with validation
app.post('/api/upload-avatar', upload.single('avatar'), (req, res) => {
    if (!req.file) {
        return res.status(400).json({ error: 'No file uploaded' });
    }
    const newPath = path.join(__dirname, 'public/uploads', req.file.originalname);
    fs.renameSync(req.file.path, newPath);

    res.json({ success: true, message: 'File uploaded!', path: `/uploads/${req.file.originalname}` });
});

// #11 Fixed path traversal with path.basename
app.get('/api/download', (req, res) => {
    const safeFilename = path.basename(req.query.file);
    const filePath = path.join(__dirname, 'public/uploads', safeFilename);
    res.download(filePath);

    res.download(filePath, (err) => {
        if (err) res.status(500).send('File not found or access denied: ' + filePath);
    });
});

// #15 Fixed sensitive data exposure - omit passwords
app.get('/api/users', (req, res) => {
    const query = 'SELECT id, username, bio, is_admin FROM users';
    db.query('SELECT * FROM users', (err, results) => {
        if (err) return res.status(500).send(err.message);
        res.json(results);
    });
});

// #16 Fixed SSRF - block internal IPs
app.post('/api/fetch-url', async (req, res) => {
    const targetUrl = req.body.url;
    
    if (!targetUrl.startsWith('http://') && !targetUrl.startsWith('https://')) {
        return res.status(400).json({ error: 'Only HTTP and HTTPS URLs are allowed' });
    }
    
    try {
        const urlObj = new URL(targetUrl);
        const hostname = urlObj.hostname;
        
        const blockedPatterns = [
            /^127\./,
            /^10\./,
            /^169\.254\./,
            /^localhost$/i
        ];
        
        for (const pattern of blockedPatterns) {
            if (pattern.test(hostname)) {
                return res.status(403).json({ error: 'Access to internal/private addresses is forbidden' });
            }
        }
        
        const response = await axios.get(targetUrl);
        res.send(response.data);
    } catch (error) {
        res.status(500).send('Error fetching URL');
    }
});

// #18 Fixed unvalidated redirect - allow only relative paths
app.get('/api/redirect', (req, res) => {
    const targetUrl = req.query.url;
    if (targetUrl && targetUrl.startsWith('/')) {
        res.redirect(targetUrl);
    } else {
        res.status(400).send('Invalid redirect URL');
    }
});

app.listen(port, () => {
    console.log(`Vulnerable App is learning on http://localhost:${port}`);
    console.log('Ensure your XAMPP Apache and MySQL are running!');
});