

require('dotenv').config(); 

const express = require("express");
const bodyParser = require("body-parser");
const mysql = require("mysql2/promise");
const bcrypt = require("bcrypt");
const jwt = require("jsonwebtoken");

const app = express();
app.use(bodyParser.json());



const PORT = process.env.PORT || 3000;
const JWT_SECRET = process.env.JWT_SECRET;
const JWT_EXPIRES_IN = process.env.JWT_EXPIRES_IN || "24h";

const MYSQL_HOST = process.env.MYSQL_HOST;
const MYSQL_PORT = process.env.MYSQL_PORT;
const MYSQL_USER = process.env.MYSQL_USER;
const MYSQL_PASSWORD = process.env.MYSQL_PASSWORD;
const MYSQL_DATABASE = process.env.MYSQL_DATABASE;


const pool = mysql.createPool({
    host: MYSQL_HOST,
    port: MYSQL_PORT,
    user: MYSQL_USER,
    password: MYSQL_PASSWORD,
    database: MYSQL_DATABASE,
    waitForConnections: true,
    connectionLimit: 10,
    queueLimit: 0
});



async function initDatabase() {
    const conn = await pool.getConnection();

    try {
        // employees table
        await conn.query(`
            CREATE TABLE IF NOT EXISTS employees (
                id INT AUTO_INCREMENT PRIMARY KEY,
                email VARCHAR(255) NOT NULL UNIQUE,
                password_hash VARCHAR(255) NOT NULL,
                full_name VARCHAR(255),
                is_active TINYINT(1) NOT NULL DEFAULT 1,
                is_admin TINYINT(1) NOT NULL DEFAULT 0,
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP
            );
        `);

        // enquiries table
        await conn.query(`
            CREATE TABLE IF NOT EXISTS enquiries (
                id INT AUTO_INCREMENT PRIMARY KEY,
                name VARCHAR(255) NOT NULL,
                email VARCHAR(255),
                phone VARCHAR(100),
                course_interest VARCHAR(255),
                notes TEXT,
                source VARCHAR(255),
                claimed_by INT NULL,
                created_by_employee_id INT NULL,
                status VARCHAR(50) NOT NULL DEFAULT 'new',
                created_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP,
                updated_at DATETIME NOT NULL DEFAULT CURRENT_TIMESTAMP ON UPDATE CURRENT_TIMESTAMP,
                FOREIGN KEY (claimed_by) REFERENCES employees(id) ON DELETE SET NULL
            );
        `);

        console.log("MySQL tables are ready.");
    } finally {
        conn.release();
    }
}


function generateToken(employee) {
    const payload = {
        id: employee.id,
        email: employee.email,
        isAdmin: employee.is_admin
    };
    return jwt.sign(payload, JWT_SECRET, { expiresIn: JWT_EXPIRES_IN });
}

async function authenticateToken(req, res, next) {
    const authHeader = req.headers["authorization"];
    if (!authHeader) return res.status(401).json({ error: "Authorization header required" });

    const parts = authHeader.split(" ");
    if (parts.length !== 2 || parts[0] !== "Bearer")
        return res.status(401).json({ error: "Malformed Authorization header" });

    const token = parts[1];

    try {
        const decoded = jwt.verify(token, JWT_SECRET);
        const [rows] = await pool.query(
            "SELECT id, email, full_name, is_admin FROM employees WHERE id = ?",
            [decoded.id]
        );

        if (rows.length === 0) return res.status(401).json({ error: "Invalid token" });

        req.employee = rows[0];
        next();
    } catch (err) {
        return res.status(401).json({ error: "Invalid token" });
    }
}


app.get("/", (req, res) => {
    res.json({ ok: true, message: "CRM API Running", timestamp: new Date() });
});


app.post("/auth/register", async (req, res) => {
    try {
        const { email, password, fullName } = req.body;

        if (!email || !password)
            return res.status(400).json({ error: "email & password required" });

        const [exists] = await pool.query("SELECT id FROM employees WHERE email = ?", [email]);
        if (exists.length > 0)
            return res.status(409).json({ error: "Employee already exists" });

        const hash = await bcrypt.hash(password, 10);

        const [result] = await pool.query(
            "INSERT INTO employees (email, password_hash, full_name) VALUES (?, ?, ?)",
            [email, hash, fullName || null]
        );

        const token = generateToken({ id: result.insertId, email, is_admin: 0 });

        res.status(201).json({
            id: result.insertId,
            email,
            fullName,
            token
        });
    } catch (error) {
        console.log(error);
        res.status(500).json({ error: "Internal server error" });
    }
});

app.post("/auth/login", async (req, res) => {
    try {
        const { email, password } = req.body;

        const [rows] = await pool.query(
            "SELECT * FROM employees WHERE email = ?",
            [email]
        );

        if (rows.length === 0)
            return res.status(401).json({ error: "Invalid credentials" });

        const employee = rows[0];
        const valid = await bcrypt.compare(password, employee.password_hash);

        if (!valid)
            return res.status(401).json({ error: "Invalid credentials" });

        const token = generateToken(employee);

        res.json({ token });
    } catch (error) {
        res.status(500).json({ error: "Internal error" });
    }
});

app.post("/enquiries", async (req, res) => {
    try {
        const { name, email, phone, courseInterest, notes, source } = req.body;

        if (!name) return res.status(400).json({ error: "name is required" });

        const [result] = await pool.query(
            `INSERT INTO enquiries (name, email, phone, course_interest, notes, source, status)
             VALUES (?, ?, ?, ?, ?, ?, 'new')`,
            [name, email || null, phone || null, courseInterest || null, notes || null, source || 'web-form']
        );

        res.status(201).json({ id: result.insertId, message: "Enquiry received" });
    } catch (err) {
        res.status(500).json({ error: "Internal server error" });
    }
});

app.get("/enquiries/unclaimed", authenticateToken, async (req, res) => {
    const [rows] = await pool.query(
        "SELECT * FROM enquiries WHERE claimed_by IS NULL ORDER BY created_at DESC"
    );
    res.json(rows);
});


app.post("/enquiries/:id/claim", authenticateToken, async (req, res) => {
    const enquiryId = req.params.id;
    const userId = req.employee.id;

    const [update] = await pool.query(
        `UPDATE enquiries
         SET claimed_by = ?, status = 'claimed'
         WHERE id = ? AND claimed_by IS NULL`,
        [userId, enquiryId]
    );

    if (update.affectedRows === 0) {
        return res.status(409).json({ error: "Already claimed or not found" });
    }

    const [enquiry] = await pool.query("SELECT * FROM enquiries WHERE id = ?", [enquiryId]);
    res.json({ success: true, enquiry: enquiry[0] });
});

app.get("/enquiries/claimed", authenticateToken, async (req, res) => {
    const [rows] = await pool.query(
        "SELECT * FROM enquiries WHERE claimed_by = ? ORDER BY updated_at DESC",
        [req.employee.id]
    );
    res.json(rows);
});

app.get("/enquiries", authenticateToken, async (req, res) => {
    const [rows] = await pool.query(
        `SELECT * FROM enquiries 
         WHERE claimed_by IS NULL OR claimed_by = ?
         ORDER BY created_at DESC`,
        [req.employee.id]
    );
    res.json(rows);
});


async function start() {
    await initDatabase();

    app.listen(PORT, () => {
        console.log("CRM API running on port", PORT);
    });
}

start();
