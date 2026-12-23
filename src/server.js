import "dotenv/config";
import express from "express";
import helmet from "helmet";
import cors from "cors";
import cookieParser from "cookie-parser";
import rateLimit from "express-rate-limit";
import bcrypt from "bcryptjs";
import { z } from "zod";
import db from "./db.js";
import { createAccessToken, createRefreshToken, verifyRefreshToken, hashToken } from "./auth.js";
import { requireAuth } from "./middleware.js";

const app = express();
const isProd = process.env.NODE_ENV === "production";
const refreshDays = Number(process.env.REFRESH_TOKEN_DAYS || 7);
const cookieOptions = {
  httpOnly: true, secure: isProd, sameSite: "strict", path: "/auth",
  maxAge: refreshDays * 24 * 60 * 60 * 1000
};

app.use(helmet());
app.use(cors({ origin: process.env.CLIENT_ORIGIN || "http://localhost:5173", credentials: true }));
app.use(express.json({ limit: "10kb" }));
app.use(cookieParser());

const authLimiter = rateLimit({ windowMs: 15 * 60 * 1000, limit: 10,
  standardHeaders: "draft-7", legacyHeaders: false });

const credentials = z.object({
  email: z.string().email().max(254).transform(v => v.toLowerCase().trim()),
  password: z.string().min(10).max(128)
});

function issueSession(res, user) {
  const refreshToken = createRefreshToken(user);
  const decoded = verifyRefreshToken(refreshToken);
  db.prepare("INSERT INTO refresh_tokens (user_id, token_hash, expires_at) VALUES (?, ?, ?)")
    .run(user.id, hashToken(refreshToken), decoded.exp * 1000);
  res.cookie("refreshToken", refreshToken, cookieOptions);
  return createAccessToken(user);
}

app.get("/health", (_req, res) => res.json({ ok: true }));

app.post("/auth/register", authLimiter, async (req, res) => {
  const parsed = credentials.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid email or password (minimum 10 characters)" });
  const { email, password } = parsed.data;
  const passwordHash = await bcrypt.hash(password, 12);
  try {
    const result = db.prepare("INSERT INTO users (email, password_hash) VALUES (?, ?)")
      .run(email, passwordHash);
    const user = { id: Number(result.lastInsertRowid), email };
    return res.status(201).json({ accessToken: issueSession(res, user), user });
  } catch (error) {
    if (String(error.code).includes("SQLITE_CONSTRAINT")) return res.status(409).json({ error: "Email already registered" });
    throw error;
  }
});

app.post("/auth/login", authLimiter, async (req, res) => {
  const parsed = credentials.safeParse(req.body);
  if (!parsed.success) return res.status(400).json({ error: "Invalid email or password" });
  const user = db.prepare("SELECT id, email, password_hash FROM users WHERE email = ?").get(parsed.data.email);
  const valid = user && await bcrypt.compare(parsed.data.password, user.password_hash);
  if (!valid) return res.status(401).json({ error: "Invalid email or password" });
  return res.json({ accessToken: issueSession(res, user), user: { id: user.id, email: user.email } });
});

app.post("/auth/refresh", authLimiter, (req, res) => {
  const token = req.cookies.refreshToken;
  if (!token) return res.status(401).json({ error: "Refresh token missing" });
  try {
    const payload = verifyRefreshToken(token);
    const stored = db.prepare("SELECT id, user_id FROM refresh_tokens WHERE token_hash = ?")
      .get(hashToken(token));
    if (!stored || stored.user_id !== Number(payload.sub)) throw new Error("Revoked token");
    db.prepare("DELETE FROM refresh_tokens WHERE id = ?").run(stored.id);
    const user = db.prepare("SELECT id, email FROM users WHERE id = ?").get(stored.user_id);
    if (!user) throw new Error("User not found");
    return res.json({ accessToken: issueSession(res, user) });
  } catch {
    res.clearCookie("refreshToken", { ...cookieOptions, maxAge: undefined });
    return res.status(401).json({ error: "Invalid, expired, or revoked refresh token" });
  }
});

app.post("/auth/logout", (req, res) => {
  const token = req.cookies.refreshToken;
  if (token) db.prepare("DELETE FROM refresh_tokens WHERE token_hash = ?").run(hashToken(token));
  res.clearCookie("refreshToken", { ...cookieOptions, maxAge: undefined });
  return res.status(204).end();
});

app.get("/auth/me", requireAuth, (req, res) => res.json({ user: req.user }));

app.use((err, _req, res, _next) => {
  console.error(err);
  res.status(500).json({ error: "Internal server error" });
});

const port = Number(process.env.PORT || 3000);
app.listen(port, () => console.log(`Auth API listening on http://localhost:${port}`));
