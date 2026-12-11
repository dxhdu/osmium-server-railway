import { randomBytes, randomUUID, scrypt } from "node:crypto";
import { promisify } from "node:util";
import { passwordMatchesAccount } from "./password-policy.mjs";

const derive = promisify(scrypt);
const emailPattern = /^[a-z0-9][a-z0-9._+%-]{0,63}@[a-z0-9.-]+\.[a-z]{2,63}$/;

export function contributorCredentials(input) {
  const email = typeof input?.email === "string" ? input.email.trim().toLowerCase() : "";
  const password = typeof input?.password === "string" && input.password.length >= 12 &&
    input.password.length <= 128 ? input.password : "";
  return { email, password, validEmail: email.length <= 254 && emailPattern.test(email) };
}

export async function hashContributorPassword(password, salt = randomBytes(16).toString("hex")) {
  const key = await derive(password, salt, 64, { N: 32768, r: 8, p: 1, maxmem: 64 * 1024 * 1024 });
  return `${salt}:${key.toString("hex")}`;
}

export async function createContributorAccount(db, input) {
  const { email, password, validEmail } = contributorCredentials(input);
  if (!validEmail || !password || passwordMatchesAccount(password, email)) return { status: 400 };
  const id = randomUUID();
  const hash = await hashContributorPassword(password);
  const result = db.prepare("INSERT INTO contributor_accounts(id,email,password) VALUES(?,?,?) ON CONFLICT(email) DO NOTHING")
    .run(id, email, hash);
  return result.changes ? { status: 201, account: { id, email } } : { status: 409 };
}
