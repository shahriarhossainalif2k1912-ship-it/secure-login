const bcrypt = require("bcrypt");
const db = require("../db");

exports.register = async (req, res) => {
  const { email, password } = req.body;

  if (password.length < 8) {
    return res.status(400).json({ msg: "Password must be 8+ chars" });
  }

  const hashed = await bcrypt.hash(password, 10);

  await db.query(
    "INSERT INTO users(email, password) VALUES($1, $2)",
    [email, hashed]
  );

  res.send("User registered");
};

const jwt = require("jsonwebtoken");
const otpGen = require("../utils/otp");
const sendEmail = require("../utils/sendEmail");

exports.login = async (req, res) => {
  const { email, password } = req.body;

  const user = await db.query("SELECT * FROM users WHERE email=$1", [email]);
  if (user.rows.length === 0) return res.send("User not found");

  const u = user.rows[0];

  if (u.is_blocked) return res.send("Account blocked");

  const match = await bcrypt.compare(password, u.password);

  if (!match) {
    await db.query(
      "UPDATE users SET failed_attempts = failed_attempts + 1 WHERE email=$1",
      [email]
    );

    if (u.failed_attempts + 1 >= 3) {
      await db.query(
        "UPDATE users SET is_blocked=true WHERE email=$1",
        [email]
      );
    }

    return res.send("Wrong password");
  }

  // reset failed attempts
  await db.query(
    "UPDATE users SET failed_attempts=0 WHERE email=$1",
    [email]
  );

  const otp = otpGen();

  await db.query(
    "UPDATE users SET otp=$1, otp_expiry=NOW() + interval '5 min' WHERE email=$2",
    [otp, email]
  );

  await sendEmail(email, "Your OTP", `OTP: ${otp}`);

  res.send("OTP sent");
};


exports.verifyOtp = async (req, res) => {
  const { email, otp } = req.body;

  const user = await db.query("SELECT * FROM users WHERE email=$1", [email]);
  const u = user.rows[0];

  if (u.otp !== otp) return res.send("Invalid OTP");

  const token = jwt.sign({ id: u.id }, process.env.JWT_SECRET, {
    expiresIn: "1h",
  });

  res.json({ token });
};

const { v4: uuidv4 } = require("uuid");

exports.resetRequest = async (req, res) => {
  const { email } = req.body;

  const token = uuidv4();

  await db.query(
    "UPDATE users SET reset_token=$1 WHERE email=$2",
    [token, email]
  );

  await sendEmail(email, "Reset Password", `Token: ${token}`);

  res.send("Reset email sent");
};

