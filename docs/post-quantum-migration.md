# Post-quantum migration guide

This guide explains what the post-quantum notices of `domain-info-fetcher` mean and how to fix them.

## The problem in one minute

Today's HTTPS connections are protected by mathematics (elliptic curves, RSA) that a large quantum
computer can break. Such a computer does not exist yet. The risk is real today anyway:

- **Harvest now, decrypt later.** Someone can record your encrypted traffic today and decrypt it
  years later. This is why the **key exchange** is the urgent part.
- **Forged identities.** Certificates and DNSSEC signatures can only be forged once a quantum
  computer exists. Nothing recorded today is affected. This part is important, but less urgent.

```mermaid
flowchart TD
    A[Run domain-info-fetcher] --> B{Key exchange}
    B -- "classical only" --> C["Status: vulnerable<br/>Fix now, see step 1 to 3"]
    B -- "hybrid ML-KEM" --> D{Certificates}
    D -- "classical" --> E["Status: partial<br/>Best state available on the public web today"]
    D -- "ML-DSA / SLH-DSA" --> F["Status: safe"]
    B -- "not testable" --> G["Status: unknown<br/>Use Node.js 22.20+ and run again"]
```

## What each status means

| Status       | Meaning                                                                                   | What to do                                       |
| ------------ | ----------------------------------------------------------------------------------------- | ------------------------------------------------ |
| `vulnerable` | The server only offers classical key exchange such as X25519 or P-256.                    | Follow the steps below.                          |
| `partial`    | The key exchange is hybrid post-quantum. Certificates are still classical.                | Prepare for PQ certificates.                     |
| `safe`       | Key exchange and the whole certificate chain use post-quantum algorithms.                 | Nothing.                                         |
| `unknown`    | The check could not run: the Node.js runtime lacks ML-KEM, or the test connection failed. | Run on Node.js 22.20+ or 24, or run again later. |

## Step 1: Make sure TLS 1.3 is enabled

Post-quantum key exchange only exists for TLS 1.3. If the report shows `TLS 1.3 off`, enable it
first. Keep TLS 1.2 for older clients and switch off TLS 1.0 and 1.1.

## Step 2: Enable the hybrid group X25519MLKEM768

`X25519MLKEM768` combines the classical X25519 with the post-quantum ML-KEM-768 (FIPS 203). The
connection stays secure as long as one of the two holds. Current Chrome, Edge and Firefox versions
already prefer it.

Your TLS software needs ML-KEM support: OpenSSL 3.5 or newer, BoringSSL, AWS-LC or Go 1.24 or
newer. Then offer the hybrid group first and keep the classical groups as fallback.

**Behind a CDN or managed load balancer** (Cloudflare, Fastly, AWS CloudFront and others): the
provider terminates TLS. Check the provider's documentation for "post-quantum" and enable it there.
Remember the connection from the CDN to your origin server as well.

**nginx** (built against OpenSSL 3.5+):

```nginx
ssl_protocols TLSv1.2 TLSv1.3;
ssl_ecdh_curve X25519MLKEM768:X25519:prime256v1;
```

**Apache httpd** (OpenSSL 3.5+):

```apache
SSLProtocol -all +TLSv1.2 +TLSv1.3
SSLOpenSSLConfCmd Groups X25519MLKEM768:X25519:prime256v1
```

**HAProxy** (OpenSSL 3.5+ or AWS-LC):

```haproxy
global
    ssl-default-bind-curves X25519MLKEM768:X25519:P-256
```

**Caddy and other Go servers:** built with Go 1.24 or newer the hybrid group is on by default.

**Node.js** (22.20+ or 24, which ship OpenSSL 3.5):

```js
https.createServer({ key, cert, ecdhCurve: 'X25519MLKEM768:X25519:prime256v1' }, handler);
```

Option names differ between software versions. Check the documentation of the version you run and
test the change on a staging system first.

## Step 3: Verify

```bash
pnpm dlx domain-info-fetcher example.com --only tls
```

The report should now show `Key exchange: hybrid (X25519MLKEM768)`. With OpenSSL 3.5+ you can
cross-check:

```bash
openssl s_client -connect example.com:443 -groups X25519MLKEM768 </dev/null
```

To keep it that way, add a check to your CI or monitoring:

```bash
pnpm dlx domain-info-fetcher example.com --only tls --fail-on medium
```

## Step 4: Prepare for post-quantum certificates

Publicly trusted certificate authorities are only starting to offer post-quantum certificates
(ML-DSA, FIPS 204). Until yours does, the notice "Certificate chain uses classical signatures"
stays. It has severity `info` and does not lower the score. You can prepare now:

1. Automate certificate issuance and renewal (ACME). A switch of the algorithm then becomes a
   configuration change.
2. Keep certificate lifetimes short.
3. Find every place where a key type or certificate is pinned or hard-coded: mobile apps, API
   clients, firewalls, hardware security modules.
4. Ask your certificate authority about its plans for ML-DSA or hybrid certificates.

## Other notices

- **Symmetric cipher has a reduced margin:** the connection uses a 128-bit cipher. Prefer
  `TLS_AES_256_GCM_SHA384` or `TLS_CHACHA20_POLY1305_SHA256` for data that must stay secret for
  decades.
- **DNSSEC signatures are not post-quantum secure:** this is true for every signed zone today,
  because no post-quantum DNSSEC algorithm is standardized yet. Keep DNSSEC enabled, use ECDSA
  P-256 or Ed25519, and automate key rollovers.

## Things to watch out for

- Hybrid key shares make the first TLS message larger. Very old middleboxes and some outdated
  clients can have trouble with this. Keep the classical groups as fallback and roll out gradually.
- Check all TLS endpoints, not only the website: APIs, mail servers, VPN gateways and the
  connection between CDN and origin.

## How the check works

`domain-info-fetcher` opens a TLS 1.3 connection that offers only post-quantum groups (the hybrid groups first, then pure ML-KEM). If
the handshake succeeds, the server supports them. Certificates are classified by the algorithm
identifiers inside the certificate. The check needs a Node.js runtime with OpenSSL 3.5
(Node.js 22.20+ or 24). On older runtimes the status is `unknown` instead of a guess.

## Standards

- FIPS 203: ML-KEM, key encapsulation
- FIPS 204: ML-DSA, signatures
- FIPS 205: SLH-DSA, hash-based signatures
- IETF TLS working group: hybrid ECDHE-MLKEM key agreement for TLS 1.3 (`X25519MLKEM768`)
