type SubtleCryptoWithTimingSafeEqual = SubtleCrypto & {
  timingSafeEqual?: (
    a: ArrayBuffer | ArrayBufferView,
    b: ArrayBuffer | ArrayBufferView
  ) => boolean;
};

/**
 * Constant-time byte comparison.
 *
 * Uses Cloudflare Workers' native `crypto.subtle.timingSafeEqual` extension
 * when available, and falls back to full-length XOR accumulation in standard
 * Web Crypto runtimes (such as Node.js or browsers).
 */
export function constantTimeEqual(a: Uint8Array, b: Uint8Array): boolean {
  if (a.byteLength !== b.byteLength) {
    return false;
  }

  const subtle = crypto.subtle as SubtleCryptoWithTimingSafeEqual;
  if (typeof subtle.timingSafeEqual === "function") {
    return subtle.timingSafeEqual(a, b);
  }

  let diff = 0;
  for (let i = 0; i < a.length; i++) {
    diff |= a[i] ^ b[i];
  }
  return diff === 0;
}
