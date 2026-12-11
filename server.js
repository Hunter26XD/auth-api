// Auth API mẫu: POST /register, POST /login, GET /me
// Chạy: JWT_SECRET=chuoi-bi-mat-dai node server.js
const express = require("express");
const bcrypt = require("bcryptjs");
const jwt = require("jsonwebtoken");

const app = express();
app.use(express.json());

const JWT_SECRET = process.env.JWT_SECRET;
if (!JWT_SECRET || JWT_SECRET.length < 32) {
  console.error("Cần đặt JWT_SECRET (ít nhất 32 ký tự)");
  process.exit(1);
}
const BCRYPT_ROUNDS = 12;
const LOGIN_ERROR = "Email hoặc mật khẩu không đúng";

// "Database" trong bộ nhớ cho bài tập (thực tế dùng DB thật)
const users = new Map(); // email -> { id, email, passwordHash, createdAt }
let nextId = 1;

// Hash giả để so sánh khi email không tồn tại -> thời gian phản hồi tương đương
const DUMMY_HASH = bcrypt.hashSync("dummy-password-for-timing", BCRYPT_ROUNDS);

const normalizeEmail = (e) => String(e || "").trim().toLowerCase();

// ---------- Rate limit theo email: 5 lần sai / 15 phút ----------
const MAX_FAILS = 5;
const WINDOW_MS = 15 * 60 * 1000;
const failures = new Map(); // email -> [timestamp, ...]

function recentFailures(email, now = Date.now()) {
  const list = (failures.get(email) || []).filter((t) => now - t < WINDOW_MS);
  failures.set(email, list);
  return list;
}

function lockRemainingMs(email) {
  const list = recentFailures(email);
  if (list.length < MAX_FAILS) return 0;
  return WINDOW_MS - (Date.now() - list[list.length - MAX_FAILS]);
}

// ---------- Routes ----------
app.post("/register", async (req, res) => {
  const email = normalizeEmail(req.body.email);
  const { password } = req.body;
  if (!/^[^\s@]+@[^\s@]+\.[^\s@]+$/.test(email) || typeof password !== "string" || password.length < 8) {
    return res.status(400).json({ error: "Email không hợp lệ hoặc mật khẩu dưới 8 ký tự" });
  }
  if (users.has(email)) {
    return res.status(409).json({ error: "Email đã được đăng ký" });
  }
  const passwordHash = await bcrypt.hash(password, BCRYPT_ROUNDS);
  const user = { id: nextId++, email, passwordHash, createdAt: new Date().toISOString() };
  users.set(email, user);
  res.status(201).json({ id: user.id, email: user.email });
});

app.post("/login", async (req, res) => {
  const email = normalizeEmail(req.body.email);
  const password = typeof req.body.password === "string" ? req.body.password : "";

  // Khóa áp dụng cho cả email không tồn tại -> không lộ email nào có tài khoản
  const lockMs = lockRemainingMs(email);
  if (lockMs > 0) {
    res.set("Retry-After", Math.ceil(lockMs / 1000));
    return res.status(429).json({ error: "Đăng nhập tạm bị khóa do nhập sai quá nhiều lần. Vui lòng thử lại sau." });
  }

  const user = users.get(email);
  const ok = await bcrypt.compare(password, user ? user.passwordHash : DUMMY_HASH);

  if (!user || !ok) {
    recentFailures(email).push(Date.now());
    return res.status(401).json({ error: LOGIN_ERROR }); // cùng một thông điệp cho mọi trường hợp
  }

  failures.delete(email); // đăng nhập đúng thì reset bộ đếm
  const token = jwt.sign({ sub: String(user.id), email: user.email }, JWT_SECRET, {
    algorithm: "HS256",
    expiresIn: "15m",
  });
  res.json({ token, tokenType: "Bearer", expiresIn: 900 });
});

function requireAuth(req, res, next) {
  const [scheme, token] = (req.get("Authorization") || "").split(" ");
  if (scheme !== "Bearer" || !token) {
    return res.status(401).json({ error: "Thiếu token" });
  }
  try {
    // Ghim thuật toán để chặn tấn công alg=none / đổi thuật toán
    req.auth = jwt.verify(token, JWT_SECRET, { algorithms: ["HS256"] });
    next();
  } catch {
    return res.status(401).json({ error: "Token không hợp lệ hoặc đã hết hạn" });
  }
}

app.get("/me", requireAuth, (req, res) => {
  const user = users.get(req.auth.email);
  if (!user || String(user.id) !== req.auth.sub) {
    return res.status(401).json({ error: "Token không hợp lệ hoặc đã hết hạn" });
  }
  res.json({ id: user.id, email: user.email, createdAt: user.createdAt });
});

const PORT = process.env.PORT || 3000;
if (require.main === module) {
  app.listen(PORT, () => console.log(`Auth API chạy tại http://localhost:${PORT}`));
}
module.exports = app;
