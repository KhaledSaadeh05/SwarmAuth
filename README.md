# SwarmAuth 🛰️

**A lightweight, certificate-based authentication framework for military drone swarm communication.**

SwarmAuth is a university cybersecurity project that simulates how a swarm of drones (UAVs) can securely authenticate each other, exchange encrypted messages, and recover from a leader failure — all while defending against real-world attacks like impersonation, replay, and man-in-the-middle.

---

## 1. Project Overview

SwarmAuth models a **Leader–Member drone swarm** coordinated through a trusted **Base Station**:

- A **Base Station** acts as a Certificate Authority — it generates ECC key pairs and issues signed X.509 certificates to every drone in the swarm.
- One drone is designated the **Leader**, and the remaining drones (**Members**) must mutually authenticate with it before they're allowed to communicate.
- Once authenticated, the Leader and each Member establish a secure session key and exchange **encrypted, tamper-proof messages**.
- If the Leader ever goes offline, the swarm automatically **re-elects a new Leader** and re-establishes secure communication — with zero manual intervention.

The project includes both a **console simulation** (`main.py`) and an **interactive Tkinter GUI dashboard** (`dashboard.py`) so the entire authentication, attack, and recovery flow can be demonstrated visually.

---

## 2. Why It Matters (Importance)

Drone swarms are increasingly used in **military, surveillance, disaster response, and smart-city** operations, where multiple UAVs exchange commands and sensor data in real time. If that communication channel isn't secured:

- A malicious actor could **inject a rogue drone** into the swarm.
- An attacker could **capture and replay** legitimate commands to cause confusion or damage.
- Someone could **impersonate a trusted drone** to feed the swarm false data.
- A **man-in-the-middle** could silently intercept and read every message.

Any one of these could compromise a mission or endanger lives. SwarmAuth demonstrates that even resource-constrained UAVs can implement **strong mutual authentication and encryption** without sacrificing real-time performance — proving that "lightweight" and "secure" aren't mutually exclusive.

---

## 3. Technologies & Protocols Used

**Languages / Tools**
- Python 3
- Tkinter — interactive GUI dashboard

**Libraries**
- [`cryptography`](https://cryptography.io/) — ECC key generation, X.509 certificates, ECDSA signing, ECDH, AES-GCM
- [`matplotlib`](https://matplotlib.org/) — evaluation graphs (latency, overhead, security metrics)

**Cryptographic Protocols**
| Protocol | Purpose |
|---|---|
| **ECC (SECP256R1)** | Lightweight elliptic-curve key pairs suitable for resource-constrained UAVs |
| **X.509 Certificates** | Bind each drone's identity to its public key, signed by the Base Station |
| **Challenge-Response with Nonces** | Proves a drone possesses its private key without ever transmitting it |
| **Station-to-Station (STS) ECDH** | Signed ephemeral key exchange — binds session keys to certified long-term identities |
| **AES-GCM** | Authenticated encryption for all drone-to-drone messages (confidentiality + integrity) |

---

## 4. Threat Mitigation (Security Features)

SwarmAuth was tested against four simulated attacks — each one is blocked by a specific design decision:

### 🚫 Unauthorized Node Injection
A rogue drone (never registered with the Base Station) tries to join the swarm.
➡️ **Blocked because** it has no valid certificate signed by the Base Station — certificate verification fails immediately.

### 🔁 Replay Attack
An attacker captures a legitimate encrypted packet and resends it later.
➡️ **Blocked because** every AES-GCM packet carries a unique nonce. SwarmAuth tracks used nonces and rejects any packet that reuses one.

### 🎭 Impersonation Attack
An attacker steals a legitimate drone's certificate but doesn't have its private key.
➡️ **Blocked because** the challenge-response step requires signing a random nonce with the *real* private key — the attacker can present a certificate but can never produce a valid signature.

### 🕵️ Man-in-the-Middle (MITM) Attack
An attacker tries to sit between the Leader and a Member during key exchange and substitute its own ephemeral ECDH key.
➡️ **Blocked because** the STS protocol requires each ephemeral key to be **signed with the drone's certified long-term private key**. The attacker cannot forge this signature, so the substitution is detected before any shared secret is derived.

**Result:** all four attacks are detected and rejected with a 100% detection rate in testing.

---

## 5. Resilience Mechanism — Leader Re-Election

If the Leader fails or goes offline, SwarmAuth doesn't just stop — it recovers automatically using a **two-stage recovery strategy**:

- **Scenario 1 — Full Election:** All available Member drones are scored using a weighted formula (`Battery 30% + Trust 30% + Signal 20% + CPU 20%`), and the highest-scoring drone becomes the new Leader.
- **Scenario 2 — Instant Handoff:** A **Deputy Leader** (the top-scoring candidate) is continuously pre-designated *before* any failure happens. If the Deputy is still online when the Leader fails, hand-off is instant — no recomputation needed.

Once a new Leader is in place, every remaining Member automatically **re-authenticates** and establishes a fresh secure session with it, restoring full swarm communication.

---

## 6. Project Structure

The codebase follows a clean, consolidated **Object-Oriented Programming (OOP)** design — related functionality is grouped into a small number of well-defined modules using inheritance, encapsulation, and abstraction.

```
SwarmAuth/
│
├── models.py            # Drone, BaseStation
├── security.py          # AuthenticationProtocol, SecureKeyExchangeProtocol,
│                         # SecureCommunication
├── attacks.py            # BaseAttackTest (abstract base class) +
│                         # UnauthorizedDroneTest, ReplayAttackTest,
│                         # ImpersonationAttackTest, MITMAttackTest
├── simulation.py         # SwarmSimulation, LeaderElection,
│                         # MetricsCollector, PerformanceEvaluator
├── config.py              # Swarm-wide constants (IDs, weights, curve, etc.)
│
├── main.py                # Full console simulation (auth → attacks → recovery)
├── dashboard.py            # Interactive Tkinter GUI dashboard
├── traffic_test.py          # Baseline vs. secure traffic + attack evaluation
├── evaluation.py             # Runs traffic_test.py 10x and averages results
└── generate_graphs.py         # Turns evaluation_results.csv into PNG charts
```

**Key OOP concepts applied:**
- **Inheritance & Polymorphism** — all four attack classes inherit from an abstract `BaseAttackTest` and override `run_test()`, so they can be iterated and invoked uniformly.
- **Encapsulation** — sensitive data (private keys, public keys, certificates, replay-nonce sets) is protected and only exposed through `@property` accessors.
- **Abstraction** — low-level cryptography (AES-GCM, ECDH, X.509) is hidden behind simple, readable method calls like `encrypt_message()` and `establish_session()`.

---

## 7. How to Run

### Clone the repository
```bash
git clone https://github.com/<your-username>/SwarmAuth.git
cd SwarmAuth
```

### Set up a virtual environment (recommended)
```bash
python -m venv .venv
```

Activate it:
- **Windows (PowerShell):** `.venv\Scripts\Activate.ps1`
- **macOS / Linux:** `source .venv/bin/activate`

### Install requirements
```bash
pip install cryptography matplotlib pandas
```

> `tkinter` is required for the dashboard and ships with most Python installers. On Linux, if it's missing, install it with `sudo apt install python3-tk`.

### Run the full console simulation
```bash
python main.py
```
Walks through registration, mutual authentication, all four attack tests, leader failure & recovery, and a final performance report.

### Run the interactive GUI dashboard
```bash
python dashboard.py
```
Deploy a Leader and Members visually, trigger authentication and attacks with the click of a button, and watch the swarm re-arrange live during leader recovery.

### Run the traffic & attack evaluation
```bash
python traffic_test.py
```
Compares baseline (unauthenticated) vs. secure (SwarmAuth) communication and re-runs the attack tests, exporting `traffic_results.csv`.

### Run the repeated statistical evaluation
```bash
python evaluation.py
```
Runs the evaluation 10 times and averages the results into `evaluation_results.csv`.

### Generate the evaluation graphs
```bash
python generate_graphs.py
```
Reads `evaluation_results.csv` (run `evaluation.py` first) and saves four charts into a `graphs/` folder: authentication latency, communication overhead, security metrics, and a before/after communication comparison.

---

## 📌 Course

Developed for **Authentication and Security Models** — The University of Jordan.

## 👥 Team Members
* **Khaled Saadeh** 
* **Alia Ahmad Aladwan** 
* **Heba Tariq Alsawaer** 
* **Raghad Khaled Salem Almarayeh**
