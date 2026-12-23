import jwt from "jsonwebtoken";
import crypto from "node:crypto";

const accessSecret = () => {
  const value = process.env.JWT_ACCESS_SECRET;
  if (!value || value.length < 32) throw new Error("JWT_ACCESS_SECRET must be at least 32 characters");
  return value;
};
const refreshSecret = () => {
  const value = process.env.JWT_REFRESH_SECRET;
  if (!value || value.length < 32) throw new Error("JWT_REFRESH_SECRET must be at least 32 characters");
  return value;
};

export function createAccessToken(user) {
  return jwt.sign({ sub: String(user.id), email: user.email, typ: "access" },
    accessSecret(), { expiresIn: process.env.ACCESS_TOKEN_TTL || "15m" });
}
export function createRefreshToken(user) {
  const days = Number(process.env.REFRESH_TOKEN_DAYS || 7);
  return jwt.sign({ sub: String(user.id), typ: "refresh", jti: crypto.randomUUID() },
    refreshSecret(), { expiresIn: `${days}d` });
}
export function verifyAccessToken(token) {
  const payload = jwt.verify(token, accessSecret());
  if (payload.typ !== "access") throw new Error("Wrong token type");
  return payload;
}
export function verifyRefreshToken(token) {
  const payload = jwt.verify(token, refreshSecret());
  if (payload.typ !== "refresh") throw new Error("Wrong token type");
  return payload;
}
export function hashToken(token) {
  return crypto.createHash("sha256").update(token).digest("hex");
}
