import { z } from "zod";

export const UsernameSchema = z
  .string()
  .trim()
  .min(3)
  .max(32)
  .regex(/^[a-zA-Z0-9_]+$/, "Only letters/numbers/_");

export const PasswordSchema = z.string().min(10).max(128);

export const IdentityPkB64Schema = z
  .string()
  .min(32)
  .max(2000)
  .regex(/^[A-Za-z0-9+/=_-]+$/);

export const OtpSchema = z
  .string()
  .trim()
  .regex(/^[0-9]{6}$/, "6 digits");

export function zodErrorToMessage(err) {
  if (!err?.issues?.length) return "Invalid input";
  return err.issues.map((i) => i.message).join(", ");
}

