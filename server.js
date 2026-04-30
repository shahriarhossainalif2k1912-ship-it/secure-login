require("dotenv").config();
const express = require("express");
const helmet = require("helmet");
const cors = require("cors");
const cookieParser = require("cookie-parser");
const csrf = require("csurf");

const app = express();

app.use(express.json());
app.use(
  helmet({
    contentSecurityPolicy: false, // 🔥 disable CSP for now
  })
); // XSS protection
app.use(cors());
app.use(cookieParser());

//app.use(csrf({ cookie: true })); // CSRF protection

app.use("/api/auth", require("./routes/auth"));
app.use(express.static("public"));

app.listen(process.env.PORT, () =>
  console.log("Server running on port " + process.env.PORT)
);
app.use(express.static("public"));