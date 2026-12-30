# Design: The Instance Key and Its Protection

- **Status:** Approved 2026-12-29 (K1–K3 decided, §8)
- **Date:** 2026-12-29
- **Part of:** [Phase 1 design](phase1-server.md), [ADR-0008](../adr/0008-vendor-built-daemons.md)

## 1. What the instance key is

Every `leaseholdd` installation has one **instance key**, an asymmetric keypair that is
the cryptographic identity of *that licensed server*.

| Half | Where it lives | Who sees it |
|------|----------------|-------------|
| **Public** | In the activation request, then **in the license** (`binding.instance_key`), signed by the vendor | Everyone: vendor, customer admin, every client app |
| **Private** | On the customer's server, and nowhere else | Only `leaseholdd`, if this design works |

### 1.1 What it signs

| Signature | Purpose |
|-----------|---------|
| **Activation request** | Proof of possession: the server that asks for a license really holds the key. |
| **Session certificate** (§5) | Delegates day-to-day signing to a short-lived in-memory key, and endorses the TLS key. |
| *(via the session key)* **Lease tokens** | "Seat granted," which the client app verifies. |
| *(via the session key)* **Event-chain positions** | Evidence for fork and rollback detection. |
| *(Phase 2)* **Usage reports** | Evidence for vendor true-up. |

### 1.2 Why it matters
The client app trusts this chain:

```
vendor key (baked into app) → license → instance key → session cert → lease token
```

**Whoever holds the instance private key can mint seats that apps accept.** The
`leaseholdd` code enforces seat counts, host binding, and expiry only as long as the key
can't be used by any *other* code. So protecting this key is the same thing as protecting
the license. Every question below is about making it as hard as possible for anything
except the genuine daemon, on the genuine machine, to use the key.

### 1.3 Why the vendor key doesn't sign lease tokens itself

The vendor's app has only the **vendor public key**, so it's natural to ask why the
vendor key doesn't sign each lease token. The answer is where the private key would have
to be.

A lease token is created **at the customer site, in real time**, every time someone starts
the app, and again every minute as a heartbeat. To sign it with the vendor key, the
vendor's **private** key would have to sit on the customer's server. Anyone with root on
that server could then copy it and sign anything: licenses with unlimited seats, perpetual
expiry, every feature. With a shared vendor key, that's every customer's licenses. The
vendor's private key must stay at the vendor.

So the vendor signs **once, offline, ahead of time**, and delegates. The license is not
just a list of features: it's also a **certificate** saying "the server whose public key
is X may hand out these seats." The app verifies each link with the key named by the link
before it:

```
 what the app has          what it checks                         what it learns
 ────────────────          ──────────────                         ──────────────
 vendor public key  ──►  license signature valid?             ──►  trust: features, counts,
 (compiled in)           (signed by vendor private key,            and "instance key = X"
                          at the vendor's office)
 instance key X     ──►  session certificate signed by X?     ──►  trust: "session key = Y,
 (from the license)      (signed on the server once a day)         valid until <time>"
 session key Y      ──►  lease token signed by Y?             ──►  seat granted
 (from session cert)     (signed on the server per checkout)
```

The app never needs the instance key or session key in advance. It learns each one from
the document above it, which it has already verified. This works the same way as HTTPS:
the browser has only CA public keys built in, the CA signs a website's certificate once,
and the website then signs each connection with its own key. Nobody expects the CA to sign
every web page.

**Why an attacker can't break the chain:**
- **Their own server** generates its own instance key Z. The license says X, so Z's
  signatures fail at the second link.
- **Edit the license to say Z** (or 500 seats): the vendor's signature no longer matches,
  so it fails at the first link.
- **Use the genuine key X** on another machine or from a patched daemon: that's why X is
  sealed to the host and the vendor binary (§4), and why it signs only a daily session
  certificate (§5).

### 1.4 Its lifecycle constraint
The license names the public key, and the vendor signs it once, offline. The key must
therefore **stay the same across restarts, upgrades, and reboots**. If it changed, every
license would become invalid and the customer would have to reactivate with the vendor,
possibly by mailing a file out of an air-gapped site. That constraint rules out some
otherwise attractive designs (§3).

## 2. Can the instance key be baked into the `leaseholdd` binary?

**It can, and it's a bad idea.** With per-customer builds (ADR-0007), the vendor could
generate the instance keypair at build time, compile the private key into that
customer's `leaseholdd`, and put the public key in the license directly. Here's why we
don't:

| Problem | Why |
|---------|-----|
| **Every copy of the binary is a working license server** | The key travels with the file. Copy the binary to any machine, add the license file, and a patched build skips the host check and serves seats. A leaked binary leaks a usable identity. |
| **The vendor holds every customer's private key** | A breach of the vendor's build system compromises every site at once. Today the vendor never sees instance private keys. |
| **It isn't harder to extract** | A key in a binary is bytes in a file. `strings` won't find it once it's obfuscated, but a reverse engineer will. That's the same effort as extracting a wrapping secret (§4), with none of the benefits below. |
| **The key can't be bound to hardware** | A key that already exists at build time can't be generated inside a TPM later (§6) or sealed to the host. |
| **Rotation means a rebuild** | Changing the key means shipping a new binary to the customer. |
| **Release artifacts become secrets** | Each customer binary must be distributed like a private key. |

**What we bake in instead** (§4, ADR-0008):
- the customer's **vendor public key(s)**, so there's no pinning step and the daemon accepts no other vendor
- a **vendor sealing secret** used to protect the key *at rest*
- the vendor ID, default port, and paths

The instance key itself is still **generated on the customer's server**, so it's unique to
that machine and never exists anywhere else.

## 3. Can `leaseholdd` hold the key only in memory?

**Not literally.** If the key existed only in RAM, every restart would produce a new key,
and the license, which names the old key, would stop working (§1.4). Reactivating with
the vendor after every reboot is unworkable, especially for air-gapped sites.

**We can get almost all of the benefit with two layers:**

1. **At rest, the key is never stored in usable form.** It's sealed to the host's
   hardware and a vendor secret (§4). The bytes on disk are useless on another machine,
   and useless without the vendor's binary.
2. **At runtime, the long-term key is in memory only for milliseconds.** At startup
   `leaseholdd` unseals it, signs a **session certificate** for a fresh in-memory
   **session key**, and wipes the long-term key. All day-to-day signing (leases, chain
   positions) uses the session key, which **is never written anywhere** and dies with the
   process (§5).

So the private key that actually signs leases *is* memory-only. The long-term identity
behind it exists at rest only in sealed form, and in memory only during a brief unseal
once a day.

## 4. Layer 1: sealing the key at rest

### 4.1 The `KeyStore` interface (Phase 1)

```go
// Package instancekey; selected at build time (ADR-0008).
type KeyStore interface {
    // Create generates a new instance key, seals it to this host, and persists it.
    Create(ctx context.Context, host hostid.Raw) (PublicKey, error)
    // Open unseals the key for a short signing window. The caller must Close it,
    // which wipes the key material.
    Open(ctx context.Context, host hostid.Raw) (Signer, error)
}

type Signer interface {
    crypto.Signer
    Close() error // wipe
}
```

`Signer` is an interface rather than raw key bytes so that a future TPM store (§6) can
sign without the key ever entering process memory.

| Implementation | Build | Protection |
|----------------|-------|------------|
| `PlainFileStore` | Tests; the default until task 7a | None (0600 file). leaseholdd logs a warning at every start while it's in use; task 7a makes `SealedStore` the default. |
| **`SealedStore`** | Open-source reference build *and* vendor builds | Host-sealed (§4.2). In the open-source build the sealing secret is a **public constant**, so it gives host binding but no secrecy. That's fine for evaluation, not for enforcement. |
| `SealedStore` + vendor secret | **Vendor builds (production)** | Host binding **and** secrecy. Unsealing needs the vendor's binary. |
| `TPMStore` | Later | Key generated in and never leaves the TPM (§6). |

### 4.2 Threshold host sealing

Goal: the key can be unsealed **only on the activated machine**, with the **same tolerance
as the license policy** (D8: 60% of weight plus one strong component), and **only by code
that knows the vendor secret**.

**Sealing** (implemented in `pkg/instancekey/sealed.go`):
1. Generate a random 32-byte seed `S`. The Ed25519 instance key is derived from it.
2. Split it: `S = S_t ⊕ S_s`.
3. **`S_t`, the threshold part:** split with Shamir secret sharing over GF(2⁸) into `n`
   main shares with threshold `k = min_score`, where `n` is the capped weight of the
   bound components. To make unsealing match `hostid.Match` **exactly**, including the
   per-kind caps (two RAID disks count once, MACs at most 2 points), main shares are
   assigned per kind: a kind with `m` components of weight `w` and cap `c` gets main
   shares `t = 1 … min(c, m·w)`, and main share `t` is itself Shamir-split among that
   kind's `m` components with threshold `⌈t/w⌉`. So `j` matching components of a kind
   recover exactly `min(c, j·w)` main shares, the same number `hostid.Match` scores.
4. **`S_s`, the strong part:** random if the policy requires a strong match (zero
   otherwise), stored in **every** strong component's ciphertext, so any one strong match
   recovers it.
5. Each component's sub-shares (and `S_s`) are encrypted with AES-256-GCM under
   `K_i = HKDF-SHA256(sealing_secret, salt, "lh-seal-v1" ‖ vendor ‖ kind ‖ raw_value)`,
   with associated data binding the ciphertext to its file, position, and component. The
   key comes from the **raw** value (the actual serial), not the salted hash that appears
   in the license.
6. Store `instance.sealed` (mode 0600): the bound component hashes (the same ones a
   license holds), the policy, the share table, and ciphertexts. **No raw values.**

**Unsealing:**
1. Collect the current raw components; for each sealed component whose hash matches,
   derive `K_i` and decrypt. Only matching components decrypt.
2. Rebuild each main share that has enough sub-shares, then `S_t` from the main shares,
   and XOR in `S_s` if required.
3. Derive the public key and require it to equal `instance.pub`. The file's header (the
   threshold, the strong flag) is **not trusted**: the real threshold is the polynomial's
   degree, and too few shares interpolate to garbage that fails this check.
4. On failure, report the score, the threshold, and *which kinds* matched or changed,
   never values. "Identifiers match but nothing decrypts" is reported as a wrong sealing
   secret (the wrong `leaseholdd` build).

A test checks the equivalence exhaustively: on four fixture machines, under three
policies, for every subset of changed identifiers, unsealing succeeds **if and only if**
`hostid.Match` accepts the host. A committed vector
(`testdata/instancekey/`) keeps old sealed files openable by future versions.

**Reseal on license install.** The key is first sealed when `leaseholdd` starts, before
any license exists, so it uses the default policy for the current fingerprint. When a
license is installed, the daemon re-seals the key to the **newest active license's
signed binding**: its component set and its policy (with active licenses of the same
binding combined: the lowest `min_score`, and a strong match only if all require one).
Without this, a vendor's more lenient policy would be defeated: the license would pass
the host check after a hardware change while the key refused to unlock. Resealing first
requires unsealing on the current host, and only components that are both present and in
the signed binding are sealed to. The previous file is kept as `instance.sealed.prev`.

**Containers and missing identifiers.** With no usable identifiers (for example inside a
container, decision D4), no key is created. The daemon still starts, `lhctl status`
explains why, and activation is refused.

**What this achieves:**
- The D8 policy is enforced **cryptographically**, not just by an `if` statement that a
  patched daemon could skip. On another machine the key can't be reconstructed at all,
  unless the attacker supplies the *original* machine's raw serials **and** the vendor
  secret.
- Copying `/var/lib/leasehold/<vendor>/` to another server copies nothing usable.
- The stock open-source build can't open a vendor build's sealed key, because it doesn't
  have the vendor secret.

**No "healing."** The seal is only ever bound to components the vendor signed. A
successful unseal never re-seals to whatever is currently present; otherwise a machine
could be replaced one part at a time and keep its identity forever. After a hardware
change the customer reactivates, and installing the new license re-seals.

### 4.3 The sealing secret (per customer)
- **One per customer** ([ADR-0007](../adr/0007-per-customer-vendor-keys.md)), generated
  by `lh-vendor customer init` / `build-secret --customer <id>` and injected into that
  customer's `leaseholdd` build as a generated Go source file (ADR-0008). A secret
  reverse-engineered from one customer's binary can't unseal the instance key at any
  other customer's site.
- It's the **only** secret in the vendor's daemon binary. Its protection is code
  obfuscation. Vendors may build with an obfuscator such as `garble`, plus their own
  anti-tamper measures. Without hardware support (§6), recovering it is possible, but
  only by reverse engineering.

## 5. Layer 2: in-memory session keys

### 5.1 How it works
Implemented in `pkg/session` (format) and `internal/server/session.go` (rotation).

At startup, and every 20 hours:
1. `KeyStore.Open()` unseals the instance key, which is now in memory.
2. Generate a fresh Ed25519 **session key** in memory with `crypto/rand`, plus the
   ECDSA P-256 **TLS key** (D2).
3. The instance key signs a **session certificate**: canonical JSON with a detached
   signature (`pkg/sigdoc`, the same construction as licenses), domain prefix
   `"leasehold-session-v1" 0x00`:

   ```json
   { "format_version": 1, "vendor": "acme", "instance_key_id": "…",
     "session_key": { "alg": "ed25519", "key": "…" },
     "tls_spki_sha256": "base64url(SHA-256(DER SubjectPublicKeyInfo))",
     "not_before": "…Z", "not_after": "…Z (24 h)", "boot_nonce": "…", "chain_seq": 0 }
   ```

   Verifiers reject certificates valid for more than 48 hours, so a stolen instance key
   can't mint long-lived session keys. `chain_seq` is filled in by the event chain
   (task 9).
4. `Signer.Close()` wipes the instance key from memory.
5. The session key signs all lease tokens and chain positions until the next rotation.
   The previous session stays in memory, and its certificate valid, until the following
   rotation, so tokens issued just before a rotation keep verifying; the session before
   that is wiped. Everything is wiped at shutdown.

If the instance key can't be unsealed (for example after a hardware change, before
reactivation), no session exists, clients won't accept the server, and the daemon
retries every minute. `lhctl status` shows the session key, its expiry, and any problem.

### 5.2 The client side
The chain the SDK checks gains one link:

```
vendor key → license → instance_key → session cert (time-valid) → lease token (session key)
                                          └── tls_spki_sha256 == TLS peer key
```

This replaces the separate TLS endorsement from D2: one session certificate covers both
the signing key and the TLS key.

### 5.3 What it buys
- A memory dump of the running daemon yields a session key that is **valid for at most
  24 hours** and **can't be renewed** without unsealing the instance key on the genuine
  host.
- The long-term key is in memory for milliseconds a day instead of permanently.
- It's the prerequisite for TPM support. A TPM signs slowly (tens of milliseconds per
  operation), which is fine for one session certificate a day but too slow for every
  heartbeat from thousands of clients.

### 5.4 Memory hygiene (best effort)
Implemented in `internal/secmem`.

- **Process:** `leaseholdd` and `lh-vendor` call `prctl(PR_SET_DUMPABLE, 0)` and set
  `RLIMIT_CORE` to 0 before loading any key. The process produces no core dumps, and only
  root can ptrace it or read `/proc/<pid>/mem`. systemd also sets `LimitCORE=0`.
- **At rest in memory:** the unsealed instance key (for its brief signing window) and
  the session keys live in dedicated anonymous mappings that are `mlock`ed (never
  swapped), marked `MADV_DONTDUMP`, and zeroed before they're unmapped. If the memory-lock
  limit is too low, they fall back to unlocked memory, the daemon warns, and
  `lhctl status` says so. Signing with a wiped session is refused rather than touching
  released memory.
- **While signing:** since Go 1.24, `crypto/ed25519` caches each private key's expanded
  form keyed by a *weak pointer to the key's memory*, and weak pointers only work on
  Go-heap memory: signing directly from a locked mapping crashes the runtime. So each
  signature uses a short-lived heap copy of the key, zeroed right after. The library's
  cached expanded key stays on the heap until that copy is garbage collected. We chose
  this over hand-written Ed25519 signing, whose risk would far exceed this exposure.
- **TLS key:** the ECDSA TLS key is a heap `big.Int` and can't be locked. It can't mint
  leases; it could only impersonate this server's TLS endpoint until its certificate
  expires.
- **Honest limit:** Go's runtime and crypto libraries copy key material internally, and
  root can always read process memory. These measures shorten exposure; they don't
  eliminate it. Only a TPM (§6) removes the key from process memory entirely.

## 6. Layer 3 (later): TPM-resident instance key

With a TPM 2.0 chip, the instance key is **generated inside the TPM and can never be
exported**, not even by root. `TPMStore.Open()` returns a `Signer` that asks the TPM to
sign the daily session certificate.

- **Defeats copying and VM cloning on physical hardware:** a clone has no TPM with that
  key. A virtual TPM (vTPM) is cloned along with its VM, so this doesn't help VMs.
- **Doesn't stop a patched binary on the same machine** from asking the TPM to sign. That
  still requires defeating the vendor build (§4.3).
- **Algorithm constraint:** TPM 2.0 supports ECDSA P-256 but generally **not Ed25519**.
  The license format must therefore allow the instance key's algorithm to vary (K3).

## 7. What's left for an attacker

| Goal | Before this design | With Layers 1 + 2 (Phase 1, vendor build) | With TPM (later) |
|------|--------------------|-------------------------------------------|------------------|
| Run the license on a second machine | Copy `instance.key` | Reverse-engineer the vendor secret **and** supply the original host's raw serials | Impossible on physical hardware |
| Run a patched daemon on the same machine | Rebuild open source, point it at the key file | Reverse-engineer the vendor binary (secret + unseal), or dump memory every 24 h | Reverse-engineer the vendor binary (patch it, then let the TPM sign) |
| Clone the VM | Works; detected (D5) | Works; detected (D5) | Works with a vTPM; detected (D5) |

The goal from D7 is met: defeating Leasehold goes from "edit open-source code" to
"reverse-engineer a vendor binary." The remaining gap, a determined reverse engineer with
root, is the same one every commercial on-prem license manager has.

## 8. Decisions (all decided 2026-12-29)

### K1: Key protection at rest in Phase 1

> **Decided 2026-12-29: Option A**, threshold host sealing with the vendor secret.

| Option | For | Against |
|--------|-----|---------|
| **A. Threshold host sealing with vendor secret (§4.2)** | Enforces the D8 policy cryptographically; tolerates the same hardware changes as the license; useless off-host or without the vendor binary. | Most complex option (~3 days). The Shamir and AEAD code needs careful review and test vectors. |
| B. Simple wrap: encrypt the key under `HKDF(vendor_secret, strong components)`, all of which must match | Simple (~1 day). | Any change to a strong component, such as replacing the boot disk, breaks unsealing, even where the license policy would still accept the machine. That means more reactivations, and the two rules contradict each other. |
| C. Plain 0600 file plus vendor-secret encryption, no host binding | Simplest. | Copying the data directory and the binary moves the key, so the protection depends entirely on the patched-daemon check. |
| D. TPM in Phase 1 | Strongest. | Not every server has a TPM, and VMs only have vTPMs. Needs `go-tpm` work and a fallback anyway. Better as Phase 2+. |

**Recommendation: A.** The interface (§4.1) keeps B, C, and D possible as alternative
stores.

### K2: In-memory session keys in Phase 1

> **Decided 2026-12-29: Option A**, 24 h session certificates rotated every 20 h.

| Option | For | Against |
|--------|-----|---------|
| **A. Yes, 24 h session certificates, rotated every 20 h** | The lease-signing key is memory-only. Required later for TPM performance. Puts the token and certificate format in place *before* the protocol freezes, so TPM support arrives without a protocol change. | ~2 days. One more link in the client chain. |
| B. No; the instance key signs tokens directly and stays in memory | Simpler. | The long-term key sits in memory permanently. Adding delegation later changes the wire format. |
| C. Yes, with 1 h certificates | Smaller window after a memory dump. | 24 unseals a day; tighter clock-skew tolerance needed between server and clients. |

**Recommendation: A.**

### K3: Instance key algorithm

> **Decided 2026-12-29: Option A**, an algorithm-agile `instance_key` (`ed25519` now, `ecdsa-p256` for TPM). See the license format spec §5.

| Option | For | Against |
|--------|-----|---------|
| **A. Algorithm-agile field (`{"alg": "ed25519" \| "ecdsa-p256", "key": …}`); Ed25519 for software stores, P-256 for TPM** | TPM support later without a format change. Costs almost nothing now, because the format isn't frozen. | The SDK must implement two verifiers, both of which are in the Go standard library. |
| B. Ed25519 only | Simplest. | TPM support later forces a format change, or rules out TPM entirely. |
| C. P-256 everywhere, now | One algorithm. | ECDSA needs a good randomness source for every signature (Go handles this safely); keys and signatures are larger; it gives up Ed25519's simplicity in the common case. |

**Recommendation: A.**
