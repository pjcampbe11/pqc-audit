# Step 2/4: getting off P-256 certificates and CA chains

Chrome stops trusting certificate chains with a **P-256 CA key** on **2027-03-15**.
Your leaf key and the CA keys above it are separate problems, so fix both.

## 1. Find what you have
```
python3 pqc_audit.py scan -i targets.csv -o chains.csv          # live endpoints
python3 pqc_audit.py files /etc/ssl /etc/pki /opt -o certs.csv  # on disk
```
Filter `chains.csv` for `kind = tls-cert` and `severity = HIGH`. Those rows
are P-256 intermediates or roots, and RSA <2048.

## 2. Reissue the leaf on P-384 (or RSA-3072+)

**certbot (Let's Encrypt)**
```
certbot certonly --key-type ecdsa --elliptic-curve secp384r1 -d example.com
# or: --key-type rsa --rsa-key-size 3072
# existing cert: add  --cert-name example.com --force-renewal
```

**acme.sh**
```
acme.sh --issue -d example.com --keylength ec-384 -w /var/www/html
```

**Manual CSR (any CA)**
```
openssl ecparam -name secp384r1 -genkey -noout -out example.key
openssl req -new -key example.key -subj "/CN=example.com" \
  -addext "subjectAltName=DNS:example.com" -out example.csr
```

## 3. Fix the chain (the CA-key part)
- **Public CA:** ask which of its intermediates and roots use P-384 or RSA keys,
  and request issuance from that hierarchy. Then re-scan. The tool reports every
  intermediate *and* the root it found in your trust store.
- **Internal PKI (AD CS, Vault, EJBCA, step-ca…):** stand up a new P-384 (or
  RSA-3072+/4096) root and issuing CA, distribute the new root, and reissue.
  Run `pqc_audit.py files --windows-store` on clients to confirm the new root
  landed and to find any P-256 roots still in use.
- Rescan with `--ca-bundle your-internal-root.pem` so private roots get classified.

## 4. Watch out for
- **Pinning:** mobile apps or devices that pin the old key or CA will break.
- **Old clients:** P-384 is universally supported. RSA-3072 is the safest bet
  for very old embedded clients.
- **Load balancers / CDNs** often hold their own cert copy. Scan the public
  hostname, not only the origin.
