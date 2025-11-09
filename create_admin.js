require("dotenv").config();
const mysql = require("mysql");
const bcrypt = require("bcrypt");

// MySQL connection
const db = mysql.createConnection({
  host: process.env.MYSQL_HOST,
  user: process.env.MYSQL_USER,
  password: process.env.MYSQL_PASS,
  database: process.env.MYSQL_DB,
});

db.connect(async (err) => {
  if (err) {
    console.error("❌ Database connection failed:", err);
    process.exit(1);
  }
  console.log("✅ Connected to MySQL");

  const username = "admin";
  const email = "admin@rakshak.com";
  const plainPassword = "333";

  try {
    const hashedPassword = await bcrypt.hash(plainPassword, 10);

    db.query(
      "INSERT INTO users (username, password, email) VALUES (?, ?, ?)",
      [username, hashedPassword, email],
      (err) => {
        if (err) {
          console.error("⚠️ Could not create admin (might already exist):", err.message);
        } else {
          console.log(`✅ Admin created successfully: ${username} / ${plainPassword}`);
        }
        db.end();
      }
    );
  } catch (err) {
    console.error("❌ Error hashing password:", err);
    db.end();
  }
});
