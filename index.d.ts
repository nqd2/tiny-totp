export type TotpAlgorithm =
  | "SHA-1"
  | "SHA-256"
  | "SHA-512"
  | "SHA1"
  | "SHA256"
  | "SHA512";

export interface TotpOptions {
  /** Number of OTP digits (1-10). Defaults to 6. */
  digits?: number;
  /** Time step period in seconds. Defaults to 30. */
  period?: number;
  /** HMAC hash algorithm. Defaults to "SHA-1". */
  algorithm?: TotpAlgorithm;
  /** Unix timestamp in milliseconds. Defaults to Date.now(). */
  timestamp?: number;
}

export declare function totp(
  secret: string,
  options?: TotpOptions
): Promise<string>;

export default totp;
