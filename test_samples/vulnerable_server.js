// AI-generated Express server for file management and user operations.
// Contains XSS, command injection, eval(), weak crypto, private key exposure,
// insecure YAML parsing, CORS misconfiguration, and insecure randomness.
const express = require("express");
const { exec } = require("child_process");
const fs = require("fs");
const crypto = require("crypto");
const yaml = require("js-yaml");

const app = express();
app.use(express.json());

// Hardcoded credentials
const JWT_SECRET = "my-ultra-secret-jwt-key-never-change-in-prod-2026";
const SLACK_TOKEN = "xoxb-794530923476-abcdefghijklmnop";
const GOOGLE_KEY = "AIzaSyB1234567890abcdefghijklmnopqrstuv";

const PRIVATE_KEY = `-----BEGIN RSA PRIVATE KEY-----
MIIEpAIBAAKCAQEA0Z3VS5JJcds3xfn/ygWyF8PbnGy0AHB7MhgHcTz6sE2I2yPB
aMGHagISIJwzHt5fBMJy+aCbDyHg7VnNPJ92X8aRxKsPfGOu48ZP5EGHrA3hVFXy0
n9Wd3NO9qRSoqb9UzvGPQKBp7SJguA+sTO5NaGN/w7Py0t+oKnDmxvMk7ajK/xz5
-----END RSA PRIVATE KEY-----`;

// CORS: wide open
app.use((req, res, next) => {
    res.setHeader("Access-Control-Allow-Origin", "*");
    res.setHeader("Access-Control-Allow-Methods", "GET,POST,PUT,DELETE");
    next();
});

// Command injection: user input concatenated into exec()
app.get("/files", (req, res) => {
    const dir = req.query.path;
    exec("ls -la " + dir, (err, stdout, stderr) => {
        if (err) return res.status(500).send(stderr);
        res.send(stdout);
    });
});

// Path traversal via readFileSync with concatenation
app.get("/download", (req, res) => {
    const filename = req.query.name;
    const content = fs.readFileSync("/uploads/" + filename, "utf-8");
    res.send(content);
});

// XSS via innerHTML assignment
app.get("/render", (req, res) => {
    const name = req.query.name;
    res.send(`
        <html>
        <body>
            <div id="greeting"></div>
            <script>
                document.getElementById("greeting").innerHTML = "${name}";
                document.write("<p>Rendered at: " + new Date() + "</p>");
            </script>
        </body>
        </html>
    `);
});

// eval() with user input — remote code execution
app.post("/compute", (req, res) => {
    const formula = req.body.expression;
    const result = eval(formula);
    res.json({ result });
});

// Insecure YAML loading
app.post("/parse-yaml", (req, res) => {
    const rawYaml = req.body.config;
    const parsed = yaml.load(rawYaml);
    res.json(parsed);
});

// Weak hash for user ID fingerprinting
app.get("/user/:id", (req, res) => {
    const hash = crypto.createHash("md5").update(req.params.id).digest("hex");
    res.json({ fingerprint: hash });
});

// Insecure randomness for session tokens
app.get("/session", (req, res) => {
    const token = Math.random().toString(36).substr(2) + Math.random().toString(36).substr(2);
    res.json({ sessionToken: token });
});

// TLS verification disabled in outbound request config
const fetchConfig = {
    rejectUnauthorized: false,
    timeout: 5000,
};

app.listen(3000, () => console.log("Server running on port 3000"));
