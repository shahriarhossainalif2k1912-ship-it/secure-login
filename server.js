require("dotenv").config();
const express = require("express");
const bcrypt = require("bcrypt");
const cors = require("cors");
const jwt = require("jsonwebtoken");
const nodemailer = require("nodemailer");
const db = require("./db");
const xss = require("xss");
const cookieParser = require("cookie-parser");
const csrf = require("csurf");

const app = express();

/* ================= MIDDLEWARE ================= */
app.use(cors());
app.use(express.json());
app.use(express.urlencoded({ extended: true }));
app.use(cookieParser());
app.use(express.static("public"));

const csrfProtection = csrf({ cookie: true });

/* ================= EMAIL ================= */
const transporter = nodemailer.createTransport({
  service: "gmail",
  auth: {
    user: process.env.EMAIL_USER,
    pass: process.env.EMAIL_PASS
  }
});

/* ================= REGISTER ================= */
app.post("/register", async (req, res) => {
  const email = xss(req.body.email);
  const password = req.body.password;

  if (password.length < 8) return res.send("Password too short");

  const hash = await bcrypt.hash(password, 10);

  db.query(
    "INSERT INTO users (email, password) VALUES (?, ?)",
    [email, hash],
    (err) => {
      if (err) return res.send("User exists");
      res.send("Registered");
    }
  );
});

/* ================= LOGIN + OTP + DEVICE CHECK ================= */
app.post("/login", csrfProtection, (req, res) => {
  const email = xss(req.body.email);
  const password = req.body.password;

  const userIp =
    req.headers["x-forwarded-for"] ||
    req.socket.remoteAddress;

  db.query(
    "SELECT * FROM users WHERE email=?",
    [email],
    async (err, result) => {
      if (err) return res.send("Server error");
      if (!result.length) return res.send("User not found");

      const user = result[0];

      if (user.is_blocked) return res.send("Account locked");

      const match = await bcrypt.compare(password, user.password);

      /* ================= WRONG PASSWORD ================= */
      if (!match) {
        const attempts = user.failed_attempts + 1;

        db.query(
          "UPDATE users SET failed_attempts=? WHERE email=?",
          [attempts, email]
        );

        if (attempts >= 3) {
          db.query(
            "UPDATE users SET is_blocked=TRUE WHERE email=?",
            [email]
          );
        }

        return res.send("Wrong password");
      }

      /* ================= NEW DEVICE LOGIN ================= */
      const isNewDevice = user.last_login_ip !== userIp;

      if (isNewDevice && user.last_login_ip !== null) {
        await transporter.sendMail({
          to: email,
          subject: "New Device Login Alert",
          text: `New login detected from IP: ${userIp}`
        });
      }

      db.query(
        "UPDATE users SET last_login_ip=? WHERE email=?",
        [userIp, email]
      );

      /* ================= OTP GENERATION ================= */
      const otp = Math.floor(100000 + Math.random() * 900000).toString();
      const expiry = Date.now() + 5 * 60 * 1000;

      db.query(
        "UPDATE users SET otp=?, otp_expiry=?, failed_attempts=0 WHERE email=?",
        [otp, expiry, email]
      );

      await transporter.sendMail({
        to: email,
        subject: "Your OTP Code",
        text: `Your OTP is ${otp}`
      });

      res.send("OTP sent");
    }
  );
});

/* ================= VERIFY OTP ================= */
app.post("/verify-otp", (req, res) => {
  const email = xss(req.body.email);
  const otp = req.body.otp;

  db.query(
    "SELECT * FROM users WHERE email=?",
    [email],
    (err, result) => {
      if (err) return res.send("Server error");
      if (!result.length) return res.send("Invalid OTP");

      const user = result[0];

      if (user.otp !== otp) return res.send("Invalid OTP");

      if (Date.now() > user.otp_expiry) {
        return res.send("OTP expired");
      }

      const token = jwt.sign(
        { id: user.id },
        process.env.JWT_SECRET,
        { expiresIn: "1h" }
      );

      res.json({
        message: "Login success",
        token
      });
    }
  );
});

/* ================= CSRF TOKEN ================= */
app.get("/csrf-token", csrfProtection, (req, res) => {
  res.json({ csrfToken: req.csrfToken() });
});

/* ================= REQUEST RESET ================= */
app.post("/request-reset", (req, res) => {
  const email = xss(req.body.email);

  const token = Math.random().toString(36).substring(2);
  const expiry = Date.now() + 10 * 60 * 1000;

  db.query(
    "UPDATE users SET reset_token=?, reset_expiry=? WHERE email=?",
    [token, expiry, email]
  );

  const link = `http://localhost:5000/reset.html?token=${token}`;

  transporter.sendMail({
    to: email,
    subject: "Reset Password",
    text: link
  });

  res.send("Reset email sent");
});

/* ================= RESET PASSWORD ================= */
app.post("/reset-password", async (req, res) => {
  const token = req.body.token;
  const newPassword = req.body.newPassword;

  db.query(
    "SELECT * FROM users WHERE reset_token=?",
    [token],
    async (err, result) => {
      if (err) return res.send("Server error");
      if (!result.length) return res.send("Invalid or expired");

      const user = result[0];

      if (Date.now() > user.reset_expiry) {
        return res.send("Expired token");
      }

      const hash = await bcrypt.hash(newPassword, 10);

      db.query(
        "UPDATE users SET password=?, reset_token=NULL WHERE id=?",
        [hash, user.id]
      );

      res.send("Password updated");
    }
  );
});

/* ================= SERVER ================= */
app.listen(5000, () => {
  console.log("Server running on port 5000");
});