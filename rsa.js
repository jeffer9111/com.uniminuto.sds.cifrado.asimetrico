/**
 * RSA (cifrado asimétrico) implementado desde cero en JavaScript.
 *
 * Objetivo: fines educativos. Implementa las piezas matemáticas del
 * algoritmo (primos, exponenciación modular, inverso modular)
 * sin depender de librerías de criptografía.
 */

'use strict';

const crypto = require('crypto'); // solo para generar bytes aleatorios

// ---------------------------------------------------------------------------
// Utilidades con BigInt
// ---------------------------------------------------------------------------

function randomBigInt(bits) {
  const bytes = Math.ceil(bits / 8);
  const buf = crypto.randomBytes(bytes);
  // Forzamos el bit más significativo a 1 para garantizar el tamaño exacto
  buf[0] |= 0x80;
  // Forzamos el bit menos significativo a 1 para que sea impar (candidato a primo)
  buf[buf.length - 1] |= 0x01;
  let hex = buf.toString('hex');
  return BigInt('0x' + hex);
}

// Exponenciación modular rápida: (base^exp) mod mod
function modPow(base, exp, mod) {
  if (mod === 1n) return 0n;
  let result = 1n;
  base = base % mod;
  while (exp > 0n) {
    if (exp & 1n) {
      result = (result * base) % mod;
    }
    exp >>= 1n;
    base = (base * base) % mod;
  }
  return result;
}

// Algoritmo de Euclides extendido: devuelve [g, x, y] tal que a*x + b*y = g = gcd(a, b)
function extendedGCD(a, b) {
  if (b === 0n) return [a, 1n, 0n];
  const [g, x1, y1] = extendedGCD(b, a % b);
  return [g, y1, x1 - (a / b) * y1];
}

// Inverso modular de a mod m (existe si gcd(a, m) === 1)
function modInverse(a, m) {
  const [g, x] = extendedGCD(a, m);
  if (g !== 1n) throw new Error('No existe inverso modular (a y m no son coprimos)');
  return ((x % m) + m) % m;
}

// Test de primalidad de Miller-Rabin (probabilístico)
function isProbablePrime(n, rounds = 20) {
  if (n < 2n) return false;
  const smallPrimes = [2n, 3n, 5n, 7n, 11n, 13n, 17n, 19n, 23n, 29n, 31n, 37n];
  for (const p of smallPrimes) {
    if (n === p) return true;
    if (n % p === 0n) return false;
  }

  // Escribimos n - 1 = 2^r * d
  let d = n - 1n;
  let r = 0n;
  while (d % 2n === 0n) {
    d /= 2n;
    r += 1n;
  }

  witnessLoop: for (let i = 0; i < rounds; i++) {
    // Testigo aleatorio en [2, n-2]
    const a = 2n + (randomBigInt(64) % (n - 4n));
    let x = modPow(a, d, n);
    if (x === 1n || x === n - 1n) continue;

    for (let j = 0n; j < r - 1n; j++) {
      x = modPow(x, 2n, n);
      if (x === n - 1n) continue witnessLoop;
    }
    return false; // compuesto
  }
  return true; // probablemente primo
}

// Genera un número primo grande con la cantidad de bits indicada
function generatePrime(bits) {
  let candidate;
  do {
    candidate = randomBigInt(bits);
  } while (!isProbablePrime(candidate));
  return candidate;
}

// ---------------------------------------------------------------------------
// Generación de llaves RSA
// ---------------------------------------------------------------------------

function generateKeyPair(bits = 1024) {
  const e = 65537n; // exponente público estándar

  let p, q, n, phi;
  do {
    p = generatePrime(bits / 2);
    q = generatePrime(bits / 2);
    n = p * q;
    phi = (p - 1n) * (q - 1n);
  } while (p === q || extendedGCD(e, phi)[0] !== 1n);

  const d = modInverse(e, phi);

  return {
    publicKey: { e, n },
    privateKey: { d, n },
  };
}

// ---------------------------------------------------------------------------
// Cifrado / descifrado
// ---------------------------------------------------------------------------
// Nota: convertimos el texto a un único entero. El mensaje debe ser más
// pequeño que el módulo n (por eso usamos claves de al menos 1024 bits para
// mensajes cortos). Para mensajes largos habría que dividir en bloques y
// aplicar padding (p. ej. OAEP), lo cual queda fuera del alcance educativo.

function textToBigInt(text) {
  const buf = Buffer.from(text, 'utf8');
  return BigInt('0x' + buf.toString('hex'));
}

function bigIntToText(num) {
  let hex = num.toString(16);
  if (hex.length % 2 !== 0) hex = '0' + hex;
  return Buffer.from(hex, 'hex').toString('utf8');
}

function encrypt(message, publicKey) {
  const m = textToBigInt(message);
  if (m >= publicKey.n) {
    throw new Error('El mensaje es demasiado largo para el tamaño de la clave.');
  }
  return modPow(m, publicKey.e, publicKey.n);
}

function decrypt(cipher, privateKey) {
  const m = modPow(cipher, privateKey.d, privateKey.n);
  return bigIntToText(m);
}

// ---------------------------------------------------------------------------
// Demostración
// ---------------------------------------------------------------------------

function demo() {
  console.log('Generando par de claves RSA (esto puede tardar unos segundos)...');
  const bits = 1024;
  const start = Date.now();
  const { publicKey, privateKey } = generateKeyPair(bits);
  console.log(`Claves generadas en ${Date.now() - start} ms\n`);

  console.log('--- Clave pública ---');
  console.log('e =', publicKey.e.toString());
  console.log('n =', publicKey.n.toString(), '\n');

  console.log('--- Clave privada ---');
  console.log('d =', privateKey.d.toString(), '\n');

  const mensaje = 'Hola, este es un mensaje secreto';
  console.log('Mensaje original :', mensaje);

  const cifrado = encrypt(mensaje, publicKey);
  console.log('Mensaje cifrado  :', cifrado.toString());

  const descifrado = decrypt(cifrado, privateKey);
  console.log('Mensaje descifrado:', descifrado);

  console.log('\n¿Coincide con el original?', descifrado === mensaje);
}

if (require.main === module) {
  demo();
}

module.exports = {
  generateKeyPair,
  encrypt,
  decrypt,
  modPow,
  modInverse,
  isProbablePrime,
  generatePrime,
};
