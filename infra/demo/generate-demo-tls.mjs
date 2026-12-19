/**
 * SecureFlow — Ephemeral Local Demo X.509v3 TLS Certificate Generator (Checkpoint 8B.2)
 *
 * Pure zero-dependency Node.js 24 (`node:crypto`) RFC 5280 / X.690 DER certificate
 * generator for the isolated local HTTPS demo stack (`*.secureflow.localhost`):
 *   1. Generates an ephemeral ECDSA P-256 Root CA keypair STRICTLY IN MEMORY —
 *      the CA private key is NEVER written to disk.
 *   2. Encodes `ca/ca.crt` with `BasicConstraints(CA:TRUE, pathlen:0)`,
 *      `KeyUsage(keyCertSign, cRLSign)`, SKI/AKI, and critical RFC 5280
 *      `NameConstraints` restricting the CA exclusively to `secureflow.localhost`
 *      and its subdomains (`*.secureflow.localhost`).
 *   3. Generates a distinct ECDSA P-256 leaf server keypair (`proxy/server.key`)
 *      and signs `proxy/server.crt` (`CA:FALSE`, `digitalSignature`, `serverAuth`,
 *      exact DNS SANs `app.secureflow.localhost`, `auth.secureflow.localhost`,
 *      `mcp.secureflow.localhost`).
 *   4. Never modifies system-wide or user certificate trust stores.
 */

import crypto from 'node:crypto';
import fs from 'node:fs';
import path from 'node:path';
import { fileURLToPath } from 'node:url';

export const DEMO_HTTPS_HOSTNAMES = Object.freeze([
  'app.secureflow.localhost',
  'auth.secureflow.localhost',
  'mcp.secureflow.localhost',
]);

export const DEMO_NAME_CONSTRAINT_SUBTREE = 'secureflow.localhost';

const OID_ECDSA_WITH_SHA256 = '1.2.840.10045.4.3.2';
const OID_COMMON_NAME = '2.5.4.3';
const OID_ORGANIZATION_NAME = '2.5.4.10';
const OID_SUBJECT_KEY_IDENTIFIER = '2.5.29.14';
const OID_KEY_USAGE = '2.5.29.15';
const OID_SUBJECT_ALT_NAME = '2.5.29.17';
const OID_BASIC_CONSTRAINTS = '2.5.29.19';
const OID_NAME_CONSTRAINTS = '2.5.29.30';
const OID_AUTHORITY_KEY_IDENTIFIER = '2.5.29.35';
const OID_EXT_KEY_USAGE = '2.5.29.37';
const OID_KP_SERVER_AUTH = '1.3.6.1.5.5.7.3.1';

function encodeDerLength(length) {
  if (length < 0x80) {
    return Buffer.from([length]);
  }
  const bytes = [];
  let remaining = length;
  while (remaining > 0) {
    bytes.unshift(remaining & 0xff);
    remaining >>>= 8;
  }
  return Buffer.from([0x80 | bytes.length, ...bytes]);
}

function encodeDerTlv(tag, contentBuffer) {
  const body = Buffer.isBuffer(contentBuffer) ? contentBuffer : Buffer.from(contentBuffer);
  return Buffer.concat([Buffer.from([tag]), encodeDerLength(body.length), body]);
}

function derSequence(items) {
  return encodeDerTlv(0x30, Buffer.concat(items));
}

function derSet(items) {
  return encodeDerTlv(0x31, Buffer.concat(items));
}

function derBooleanTrue() {
  return Buffer.from([0x01, 0x01, 0xff]);
}

function derNonNegativeInteger(valueBufferOrInt) {
  let bytes;
  if (typeof valueBufferOrInt === 'number') {
    if (!Number.isInteger(valueBufferOrInt) || valueBufferOrInt < 0) {
      throw new Error('DER integer must be a non-negative integer');
    }
    if (valueBufferOrInt === 0) {
      bytes = Buffer.from([0x00]);
    } else {
      const arr = [];
      let v = valueBufferOrInt;
      while (v > 0) {
        arr.unshift(v & 0xff);
        v >>>= 8;
      }
      bytes = Buffer.from(arr);
    }
  } else {
    bytes = Buffer.from(valueBufferOrInt);
    let offset = 0;
    while (offset < bytes.length - 1 && bytes[offset] === 0x00) {
      offset += 1;
    }
    bytes = bytes.subarray(offset);
  }
  if ((bytes[0] & 0x80) !== 0) {
    bytes = Buffer.concat([Buffer.from([0x00]), bytes]);
  }
  return encodeDerTlv(0x02, bytes);
}

function derOid(oidString) {
  const parts = oidString.split('.').map((p) => Number.parseInt(p, 10));
  if (parts.length < 2 || parts.some((n) => !Number.isInteger(n) || n < 0)) {
    throw new Error(`Invalid OID: ${oidString}`);
  }
  const encoded = [40 * parts[0] + parts[1]];
  for (let i = 2; i < parts.length; i++) {
    let val = parts[i];
    if (val === 0) {
      encoded.push(0);
      continue;
    }
    const base128 = [];
    while (val > 0) {
      base128.unshift(val & 0x7f);
      val = Math.floor(val / 128);
    }
    for (let j = 0; j < base128.length - 1; j++) {
      base128[j] |= 0x80;
    }
    encoded.push(...base128);
  }
  return encodeDerTlv(0x06, Buffer.from(encoded));
}

function derOctetString(buf) {
  return encodeDerTlv(0x04, buf);
}

function derBitString(buf, unusedBits = 0) {
  return encodeDerTlv(0x03, Buffer.concat([Buffer.from([unusedBits]), buf]));
}

function derUtf8String(text) {
  return encodeDerTlv(0x0c, Buffer.from(text, 'utf8'));
}

function derUtcTime(date) {
  const pad2 = (n) => String(n).padStart(2, '0');
  const year = date.getUTCFullYear();
  if (year < 1950 || year >= 2050) {
    const generalized =
      `${year}${pad2(date.getUTCMonth() + 1)}${pad2(date.getUTCDate())}` +
      `${pad2(date.getUTCHours())}${pad2(date.getUTCMinutes())}${pad2(date.getUTCSeconds())}Z`;
    return encodeDerTlv(0x18, Buffer.from(generalized, 'ascii'));
  }
  const yy = pad2(year % 100);
  const utc =
    `${yy}${pad2(date.getUTCMonth() + 1)}${pad2(date.getUTCDate())}` +
    `${pad2(date.getUTCHours())}${pad2(date.getUTCMinutes())}${pad2(date.getUTCSeconds())}Z`;
  return encodeDerTlv(0x17, Buffer.from(utc, 'ascii'));
}

function buildDistinguishedName({ organization, commonName }) {
  const rdns = [
    derSet([derSequence([derOid(OID_ORGANIZATION_NAME), derUtf8String(organization)])]),
    derSet([derSequence([derOid(OID_COMMON_NAME), derUtf8String(commonName)])]),
  ];
  return derSequence(rdns);
}

function buildExtension(oid, critical, extnValueDer) {
  const fields = [derOid(oid)];
  if (critical) {
    fields.push(derBooleanTrue());
  }
  fields.push(derOctetString(extnValueDer));
  return derSequence(fields);
}

function computeEcSubjectKeyIdentifier(publicKey) {
  const jwk = publicKey.export({ format: 'jwk' });
  const uncompressedPoint = Buffer.concat([
    Buffer.from([0x04]),
    Buffer.from(jwk.x, 'base64url'),
    Buffer.from(jwk.y, 'base64url'),
  ]);
  return crypto.createHash('sha1').update(uncompressedPoint).digest();
}

function generateSerialBytes() {
  const raw = crypto.randomBytes(16);
  raw[0] = (raw[0] & 0x7f) | 0x01;
  return raw;
}

function derToPem(label, derBuffer) {
  const b64 = derBuffer.toString('base64');
  const lines = b64.match(/.{1,64}/g) ?? [];
  return `-----BEGIN ${label}-----\n${lines.join('\n')}\n-----END ${label}-----\n`;
}

function signX509Certificate({
  serialBytes,
  issuerDer,
  subjectDer,
  notBefore,
  notAfter,
  subjectSpkiDer,
  extensions,
  issuerPrivateKey,
}) {
  // RFC 5758 §3.2: ECDSA-with-SHA256 AlgorithmIdentifier MUST omit NULL parameters.
  const sigAlgDer = derSequence([derOid(OID_ECDSA_WITH_SHA256)]);
  const versionExplicit = encodeDerTlv(0xa0, derNonNegativeInteger(2)); // v3 = 2
  const validityDer = derSequence([derUtcTime(notBefore), derUtcTime(notAfter)]);
  const extensionsExplicit = encodeDerTlv(0xa3, derSequence(extensions));

  const tbsCertificate = derSequence([
    versionExplicit,
    derNonNegativeInteger(serialBytes),
    sigAlgDer,
    issuerDer,
    validityDer,
    subjectDer,
    subjectSpkiDer,
    extensionsExplicit,
  ]);

  const signatureDer = crypto.sign('sha256', tbsCertificate, issuerPrivateKey);
  const fullCertDer = derSequence([tbsCertificate, sigAlgDer, derBitString(signatureDer, 0)]);
  return derToPem('CERTIFICATE', fullCertDer);
}

/**
 * Generates an ephemeral Name-Constrained Root CA (private key discarded in memory)
 * and a SAN-bound TLS leaf certificate for `app/auth/mcp.secureflow.localhost`.
 */
export function createDemoTlsMaterial({
  hostnames = DEMO_HTTPS_HOSTNAMES,
  nameConstraintSubtree = DEMO_NAME_CONSTRAINT_SUBTREE,
  validityDays = 14,
} = {}) {
  if (!Array.isArray(hostnames) || hostnames.length === 0) {
    throw new Error('At least one DNS SAN hostname is required');
  }
  for (const h of hostnames) {
    if (
      typeof h !== 'string' ||
      !/^[a-z0-9](?:[a-z0-9-]*[a-z0-9])?(?:\.[a-z0-9](?:[a-z0-9-]*[a-z0-9])?)+$/i.test(h)
    ) {
      throw new Error(`Invalid DNS SAN hostname '${String(h)}'`);
    }
    const lower = h.toLowerCase();
    const constraintLower = nameConstraintSubtree.toLowerCase();
    if (lower !== constraintLower && !lower.endsWith(`.${constraintLower}`)) {
      throw new Error(
        `Hostname '${h}' violates permitted NameConstraints subtree '${nameConstraintSubtree}'`,
      );
    }
  }

  const nowMs = Date.now();
  const notBefore = new Date(nowMs - 5 * 60_000);
  const caNotAfter = new Date(nowMs + Math.max(validityDays, 30) * 86_400_000);
  const leafNotAfter = new Date(nowMs + validityDays * 86_400_000);

  // 1. Ephemeral Root CA keypair (private key never exported or persisted)
  const caKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const caSpkiDer = caKeys.publicKey.export({ type: 'spki', format: 'der' });
  const caSki = computeEcSubjectKeyIdentifier(caKeys.publicKey);
  const caDnDer = buildDistinguishedName({
    organization: 'SecureFlow Local Demo',
    commonName: 'SecureFlow Local Demo Ephemeral Root CA',
  });

  // NameConstraints ::= SEQUENCE { permittedSubtrees [0] IMPLICIT GeneralSubtrees }
  // GeneralSubtrees ::= SEQUENCE SIZE (1..MAX) OF GeneralSubtree (implicit tag 0xa0 replaces 0x30)
  // GeneralSubtree ::= SEQUENCE { base [2] IMPLICIT IA5String (dNSName) }
  const generalSubtree = derSequence([
    encodeDerTlv(0x82, Buffer.from(nameConstraintSubtree, 'ascii')),
  ]);
  const nameConstraintsDer = derSequence([encodeDerTlv(0xa0, generalSubtree)]);

  const caExtensions = [
    // BasicConstraints(critical): CA=TRUE, pathLenConstraint=0
    buildExtension(
      OID_BASIC_CONSTRAINTS,
      true,
      derSequence([derBooleanTrue(), derNonNegativeInteger(0)]),
    ),
    // KeyUsage(critical): keyCertSign(5) | cRLSign(6) -> 0x06 with 1 trailing unused bit
    buildExtension(OID_KEY_USAGE, true, derBitString(Buffer.from([0x06]), 1)),
    buildExtension(OID_SUBJECT_KEY_IDENTIFIER, false, derOctetString(caSki)),
    buildExtension(
      OID_AUTHORITY_KEY_IDENTIFIER,
      false,
      derSequence([encodeDerTlv(0x80, caSki)]),
    ),
    buildExtension(OID_NAME_CONSTRAINTS, true, nameConstraintsDer),
  ];

  const caCertPem = signX509Certificate({
    serialBytes: generateSerialBytes(),
    issuerDer: caDnDer,
    subjectDer: caDnDer,
    notBefore,
    notAfter: caNotAfter,
    subjectSpkiDer: caSpkiDer,
    extensions: caExtensions,
    issuerPrivateKey: caKeys.privateKey,
  });

  // 2. Server Leaf keypair & SAN certificate
  const leafKeys = crypto.generateKeyPairSync('ec', { namedCurve: 'prime256v1' });
  const leafSpkiDer = leafKeys.publicKey.export({ type: 'spki', format: 'der' });
  const leafSki = computeEcSubjectKeyIdentifier(leafKeys.publicKey);
  const leafDnDer = buildDistinguishedName({
    organization: 'SecureFlow Local Demo',
    commonName: hostnames[0],
  });

  // BasicConstraints(critical): CA=FALSE (canonical DER omits DEFAULT FALSE -> empty SEQUENCE)
  const leafBasicConstraintsDer = derSequence([]);
  // KeyUsage(critical): digitalSignature(0) -> 0x80 with 7 trailing unused bits
  const leafKeyUsageDer = derBitString(Buffer.from([0x80]), 7);
  const leafEkuDer = derSequence([derOid(OID_KP_SERVER_AUTH)]);
  const sanEntries = hostnames.map((h) => encodeDerTlv(0x82, Buffer.from(h, 'ascii')));
  const leafSanDer = derSequence(sanEntries);

  const leafExtensions = [
    buildExtension(OID_BASIC_CONSTRAINTS, true, leafBasicConstraintsDer),
    buildExtension(OID_KEY_USAGE, true, leafKeyUsageDer),
    buildExtension(OID_EXT_KEY_USAGE, false, leafEkuDer),
    buildExtension(OID_SUBJECT_KEY_IDENTIFIER, false, derOctetString(leafSki)),
    buildExtension(
      OID_AUTHORITY_KEY_IDENTIFIER,
      false,
      derSequence([encodeDerTlv(0x80, caSki)]),
    ),
    buildExtension(OID_SUBJECT_ALT_NAME, false, leafSanDer),
  ];

  const leafCertPem = signX509Certificate({
    serialBytes: generateSerialBytes(),
    issuerDer: caDnDer,
    subjectDer: leafDnDer,
    notBefore,
    notAfter: leafNotAfter,
    subjectSpkiDer: leafSpkiDer,
    extensions: leafExtensions,
    issuerPrivateKey: caKeys.privateKey,
  });

  const serverKeyPem = leafKeys.privateKey.export({ type: 'pkcs8', format: 'pem' });
  const fullchainCertPem = `${leafCertPem}${caCertPem}`;

  // 3. Cryptographic self-test via OpenSSL X509Certificate bindings
  const parsedCa = new crypto.X509Certificate(caCertPem);
  const parsedLeaf = new crypto.X509Certificate(leafCertPem);
  if (!parsedCa.ca || parsedLeaf.ca) {
    throw new Error('X.509 CA basicConstraints self-check failed');
  }
  if (!parsedCa.verify(parsedCa.publicKey) || !parsedLeaf.verify(parsedCa.publicKey)) {
    throw new Error('X.509 ECDSA signature chain verification self-check failed');
  }
  if (!parsedLeaf.checkPrivateKey(leafKeys.privateKey)) {
    throw new Error('X.509 leaf certificate does not match generated private key');
  }
  for (const h of hostnames) {
    if (parsedLeaf.checkHost(h) !== h) {
      throw new Error(`X.509 SAN checkHost failed for expected hostname '${h}'`);
    }
  }
  if (parsedLeaf.checkHost('untrusted.secureflow.localhost') !== undefined) {
    throw new Error('X.509 SAN checkHost unexpectedly matched unlisted subdomain');
  }

  return {
    caCertPem,
    leafCertPem,
    fullchainCertPem,
    serverKeyPem,
    caFingerprint256: parsedCa.fingerprint256,
    leafFingerprint256: parsedLeaf.fingerprint256,
    hostnames: [...hostnames],
  };
}

/**
 * Writes separated CA and proxy TLS mount directories:
 *   - `<outDir>/ca/ca.crt`           (mounted read-only into `demo-api` & `demo-mcp`)
 *   - `<outDir>/proxy/server.crt`    (mounted read-only into `demo-proxy` ONLY)
 *   - `<outDir>/proxy/server.key`    (mounted read-only into `demo-proxy` ONLY)
 * Zero CA private key (`ca.key`) is ever written to disk.
 */
export function writeDemoTlsDirectory(outDir, options = {}) {
  const resolvedRoot = path.resolve(outDir);
  const caDir = path.join(resolvedRoot, 'ca');
  const proxyDir = path.join(resolvedRoot, 'proxy');

  fs.mkdirSync(resolvedRoot, { recursive: true, mode: 0o700 });
  fs.chmodSync(resolvedRoot, 0o700);
  fs.mkdirSync(caDir, { recursive: true, mode: 0o755 });
  fs.chmodSync(caDir, 0o755);
  fs.mkdirSync(proxyDir, { recursive: true, mode: 0o755 });
  fs.chmodSync(proxyDir, 0o755);

  const material = createDemoTlsMaterial(options);
  const caCertPath = path.join(caDir, 'ca.crt');
  const serverCertPath = path.join(proxyDir, 'server.crt');
  const serverKeyPath = path.join(proxyDir, 'server.key');

  fs.writeFileSync(caCertPath, material.caCertPem, { encoding: 'utf8', mode: 0o644 });
  fs.writeFileSync(serverCertPath, material.fullchainCertPem, { encoding: 'utf8', mode: 0o644 });
  // Readable by unprivileged `nginx` uid=101 inside `demo-proxy` bind mount while protected
  // on the host by the enclosing 0700 `resolvedRoot` directory.
  fs.writeFileSync(serverKeyPath, material.serverKeyPem, { encoding: 'utf8', mode: 0o644 });

  return {
    rootDir: resolvedRoot,
    caDir,
    proxyDir,
    caCertPath,
    serverCertPath,
    serverKeyPath,
    caFingerprint256: material.caFingerprint256,
    leafFingerprint256: material.leafFingerprint256,
    hostnames: material.hostnames,
  };
}

const isMain =
  process.argv[1] !== undefined &&
  path.resolve(process.argv[1]) === fileURLToPath(import.meta.url);

if (isMain) {
  const targetDir =
    process.argv[2]?.trim() ||
    path.resolve(path.dirname(fileURLToPath(import.meta.url)), '.runtime/tls');
  const written = writeDemoTlsDirectory(targetDir);
  console.log(
    JSON.stringify(
      {
        status: 'generated',
        caCertPath: written.caCertPath,
        caFingerprint256: written.caFingerprint256,
        leafFingerprint256: written.leafFingerprint256,
        hostnames: written.hostnames,
        caPrivateKeyPersisted: false,
        systemTrustStoreModified: false,
      },
      null,
      2,
    ),
  );
}
