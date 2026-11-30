/**
 * Cartão Macaé Digital — Módulo Criptográfico Web Crypto API (ECDSA P-256 / ES256)
 *
 * Totalmente compatível com backend/app/core/crypto.py:
 * - Geração de par ECDSA P-256 (SECP256R1) com extractable: false (chave privada não-exportável).
 * - Exportação da chave pública em SubjectPublicKeyInfo (SPKI PEM).
 * - Assinatura de desafio canônico "{card_public_id}:{challenge_nonce}" em IEEE P1363 raw (64 bytes, base64url).
 * - Verificação offline de Certificado de Lease (JWT ES256 assinado pela Chave Pública Municipal).
 */

const LEASE_ISSUER = "cartao-macae-digital";

export function assertWebCryptoAvailable() {
  if (!window.crypto || !window.crypto.subtle) {
    throw new Error(
      "Web Crypto API indisponível neste contexto. Acesse via http://localhost:8000/simulator ou HTTPS."
    );
  }
}

export function arrayBufferToBase64(buffer) {
  const bytes = buffer instanceof Uint8Array ? buffer : new Uint8Array(buffer);
  let binary = "";
  for (let i = 0; i < bytes.length; i += 1) {
    binary += String.fromCharCode(bytes[i]);
  }
  return btoa(binary);
}

export function base64ToUint8Array(b64) {
  const cleaned = b64.replace(/\s+/g, "");
  const binary = atob(cleaned);
  const bytes = new Uint8Array(binary.length);
  for (let i = 0; i < binary.length; i += 1) {
    bytes[i] = binary.charCodeAt(i);
  }
  return bytes;
}

export function bytesToBase64Url(buffer) {
  return arrayBufferToBase64(buffer)
    .replace(/\+/g, "-")
    .replace(/\//g, "_")
    .replace(/=+$/g, "");
}

export function base64UrlToUint8Array(b64url) {
  const cleaned = b64url.trim().replace(/-/g, "+").replace(/_/g, "/");
  const padding = "=".repeat((4 - (cleaned.length % 4)) % 4);
  return base64ToUint8Array(cleaned + padding);
}

function decodeBase64UrlJson(segment) {
  const bytes = base64UrlToUint8Array(segment);
  const text = new TextDecoder().decode(bytes);
  return JSON.parse(text);
}

export function spkiBufferToPem(spkiBuffer) {
  const b64 = arrayBufferToBase64(spkiBuffer);
  const lines = b64.match(/.{1,64}/g) || [];
  return `-----BEGIN PUBLIC KEY-----\n${lines.join("\n")}\n-----END PUBLIC KEY-----`;
}

export function pemToSpkiUint8Array(pem) {
  const body = pem
    .replace(/-----BEGIN PUBLIC KEY-----/g, "")
    .replace(/-----END PUBLIC KEY-----/g, "")
    .replace(/\s+/g, "");
  return base64ToUint8Array(body);
}

/**
 * Gera um par de chaves ECDSA P-256 (SECP256R1) com chave privada NÃO-exportável.
 * A chave privada (CryptoKey) deve ser salva diretamente no IndexedDB.
 */
export async function generateDeviceKeyPair() {
  assertWebCryptoAvailable();
  const keyPair = await window.crypto.subtle.generateKey(
    {
      name: "ECDSA",
      namedCurve: "P-256",
    },
    false, // extractable: false -> chave privada nunca sai do dispositivo/browser
    ["sign", "verify"]
  );

  const spkiBuffer = await window.crypto.subtle.exportKey("spki", keyPair.publicKey);
  const publicKeyPem = spkiBufferToPem(spkiBuffer);

  return {
    privateKey: keyPair.privateKey,
    publicKey: keyPair.publicKey,
    publicKeyPem,
  };
}

/**
 * Importa uma chave pública ECDSA P-256 em formato SPKI PEM para verificação via Web Crypto.
 */
export async function importSpkiPublicKey(publicKeyPem) {
  assertWebCryptoAvailable();
  const derBytes = pemToSpkiUint8Array(publicKeyPem);
  return window.crypto.subtle.importKey(
    "spki",
    derBytes,
    {
      name: "ECDSA",
      namedCurve: "P-256",
    },
    true,
    ["verify"]
  );
}

export function canonicalTapMessage(cardPublicId, challengeNonce) {
  return `${cardPublicId.trim().toUpperCase()}:${challengeNonce.trim()}`;
}

/**
 * Assina o desafio canônico "{card_public_id}:{challenge_nonce}" localmente (100% offline)
 * usando a chave privada ECDSA P-256 não-exportável armazenada no dispositivo.
 * Retorna assinatura raw IEEE P1363 (64 bytes) em base64url.
 */
export async function signTapChallenge(privateKey, cardPublicId, challengeNonce) {
  assertWebCryptoAvailable();
  const message = canonicalTapMessage(cardPublicId, challengeNonce);
  const encoded = new TextEncoder().encode(message);
  const signatureBuffer = await window.crypto.subtle.sign(
    {
      name: "ECDSA",
      hash: { name: "SHA-256" },
    },
    privateKey,
    encoded
  );
  return bytesToBase64Url(signatureBuffer);
}

/**
 * Verifica localmente (no validador offline) a assinatura ECDSA P-256 do dispositivo
 * sobre "{card_public_id}:{challenge_nonce}".
 */
export async function verifyTapChallenge(
  userPublicKeyPem,
  cardPublicId,
  challengeNonce,
  signatureB64Url
) {
  assertWebCryptoAvailable();
  try {
    const publicKey = await importSpkiPublicKey(userPublicKeyPem);
    const sigBytes = base64UrlToUint8Array(signatureB64Url);
    if (sigBytes.length !== 64) {
      return false;
    }
    const message = canonicalTapMessage(cardPublicId, challengeNonce);
    const encoded = new TextEncoder().encode(message);
    return await window.crypto.subtle.verify(
      {
        name: "ECDSA",
        hash: { name: "SHA-256" },
      },
      publicKey,
      sigBytes,
      encoded
    );
  } catch {
    return false;
  }
}

/**
 * Decodifica header/payload do JWT sem verificar assinatura (apenas para inspeção visual).
 */
export function decodeJwtUnsafe(token) {
  try {
    const parts = token.split(".");
    if (parts.length !== 3) return null;
    return {
      header: decodeBase64UrlJson(parts[0]),
      claims: decodeBase64UrlJson(parts[1]),
    };
  } catch {
    return null;
  }
}

/**
 * Verifica um Certificado de Lease ES256 (ECDSA P-256 + SHA-256) 100% offline no validador Prodata
 * utilizando apenas a Chave Pública Municipal em cache.
 */
export async function verifyLeaseCertificateOffline(
  leaseJwt,
  municipalPublicKeyPem,
  expectedCardPublicId,
  nowDate = new Date()
) {
  assertWebCryptoAvailable();

  if (!municipalPublicKeyPem || !municipalPublicKeyPem.includes("BEGIN PUBLIC KEY")) {
    return {
      valid: false,
      reason: "MUNICIPAL_KEY_MISSING",
      displayMessage: "SEM CHAVE MUNICIPAL EM CACHE (BAIXE A HOTLIST)",
    };
  }

  if (!leaseJwt || typeof leaseJwt !== "string") {
    return {
      valid: false,
      reason: "MISSING_DIGITAL_CREDENTIALS",
      displayMessage: "CERTIFICADO DE LEASE AUSENTE",
    };
  }

  const parts = leaseJwt.split(".");
  if (parts.length !== 3) {
    return {
      valid: false,
      reason: "INVALID_LEASE_CERTIFICATE",
      displayMessage: "CERTIFICADO DE LEASE MALFORMADO",
    };
  }

  const [headerB64, payloadB64, signatureB64] = parts;
  let header;
  let claims;
  try {
    header = decodeBase64UrlJson(headerB64);
    claims = decodeBase64UrlJson(payloadB64);
  } catch {
    return {
      valid: false,
      reason: "INVALID_LEASE_CERTIFICATE",
      displayMessage: "CERTIFICADO DE LEASE CORROMPIDO",
    };
  }

  if (header.alg !== "ES256") {
    return {
      valid: false,
      reason: "INVALID_LEASE_CERTIFICATE",
      displayMessage: `ALGORITMO INVALIDO (${header.alg || "?"})`,
    };
  }

  // 1. Verificação criptográfica ES256 com a Chave Pública Municipal
  let sigValid = false;
  try {
    const municipalKey = await importSpkiPublicKey(municipalPublicKeyPem);
    const sigBytes = base64UrlToUint8Array(signatureB64);
    const signingInput = new TextEncoder().encode(`${headerB64}.${payloadB64}`);
    sigValid = await window.crypto.subtle.verify(
      {
        name: "ECDSA",
        hash: { name: "SHA-256" },
      },
      municipalKey,
      sigBytes,
      signingInput
    );
  } catch {
    sigValid = false;
  }

  if (!sigValid) {
    return {
      valid: false,
      reason: "INVALID_LEASE_CERTIFICATE",
      displayMessage: "ASSINATURA MUNICIPAL DO LEASE INVALIDA",
    };
  }

  // 2. Emissor oficial
  if (claims.iss !== LEASE_ISSUER) {
    return {
      valid: false,
      reason: "INVALID_LEASE_CERTIFICATE",
      displayMessage: "EMISSOR DO CERTIFICADO INVALIDO",
    };
  }

  // 3. Expiração do Lease
  const nowSeconds = Math.floor(nowDate.getTime() / 1000);
  if (typeof claims.exp !== "number" || nowSeconds > claims.exp) {
    return {
      valid: false,
      reason: "LEASE_EXPIRED",
      displayMessage: "CERTIFICADO DE LEASE EXPIRADO",
    };
  }

  // 4. Correspondência de card_public_id
  const normalizedExpected = expectedCardPublicId.trim().toUpperCase();
  if ((claims.card_public_id || "").toUpperCase() !== normalizedExpected) {
    return {
      valid: false,
      reason: "LEASE_CARD_MISMATCH",
      displayMessage: "CERTIFICADO NAO CORRESPONDE AO CARTAO",
    };
  }

  if (!claims.user_public_key_pem) {
    return {
      valid: false,
      reason: "MISSING_CARD_PUBLIC_KEY",
      displayMessage: "LEASE SEM CHAVE PUBLICA DO DISPOSITIVO",
    };
  }

  return {
    valid: true,
    header,
    claims,
  };
}

/**
 * Gera um nonce aleatório criptograficamente seguro (32 caracteres hex).
 */
export function generateChallengeNonce(byteLength = 16) {
  const bytes = new Uint8Array(byteLength);
  window.crypto.getRandomValues(bytes);
  return Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
}

/**
 * Gera UUID v4 para idempotency_key.
 */
export function generateIdempotencyKey() {
  if (typeof window.crypto.randomUUID === "function") {
    return window.crypto.randomUUID();
  }
  const bytes = new Uint8Array(16);
  window.crypto.getRandomValues(bytes);
  bytes[6] = (bytes[6] & 0x0f) | 0x40;
  bytes[8] = (bytes[8] & 0x3f) | 0x80;
  const hex = Array.from(bytes, (b) => b.toString(16).padStart(2, "0")).join("");
  return `${hex.slice(0, 8)}-${hex.slice(8, 12)}-${hex.slice(12, 16)}-${hex.slice(16, 20)}-${hex.slice(20)}`;
}

/**
 * Gera um CPF brasileiro matematicamente válido (Módulo 11) para testes rápidos.
 */
export function generateValidCpf(formatted = true) {
  let digits;
  do {
    const random = new Uint8Array(9);
    window.crypto.getRandomValues(random);
    digits = Array.from(random, (v) => v % 10);
  } while (new Set(digits).size === 1);

  const calcCheckDigit = (slice) => {
    const factorStart = slice.length + 1;
    const sum = slice.reduce((acc, d, idx) => acc + d * (factorStart - idx), 0);
    const mod = (sum * 10) % 11;
    return mod === 10 ? 0 : mod;
  };

  digits.push(calcCheckDigit(digits));
  digits.push(calcCheckDigit(digits));

  const raw = digits.join("");
  if (!formatted) return raw;
  return `${raw.slice(0, 3)}.${raw.slice(3, 6)}.${raw.slice(6, 9)}-${raw.slice(9, 11)}`;
}
