"""
SwarmAuth - Domain Models
==========================

Consolidates the swarm's core data models:

    - Drone        : a single UAV (Leader or Member) and its
                      cryptographic identity.
    - BaseStation   : the trusted Certificate Authority that
                      registers drones and issues certificates.

Encapsulation
-------------
Cryptographic material (private/public keys, certificates) and
the internal session-key store are kept in protected attributes
(single leading underscore) and exposed only through ``@property``
accessors. External modules (authentication, key exchange, the
dashboard, etc.) keep using the exact same attribute names as
before (e.g. ``drone.private_key``, ``base_station.public_key``),
so no behavior changes - only how the data is stored internally.
"""

from datetime import datetime, timedelta, timezone
from typing import Dict, Optional

from cryptography import x509
from cryptography.hazmat.primitives import hashes
from cryptography.hazmat.primitives.asymmetric import ec
from cryptography.hazmat.primitives.asymmetric.ec import (
    EllipticCurvePrivateKey,
    EllipticCurvePublicKey,
)
from cryptography.x509.oid import NameOID

from config import CERTIFICATE_VALIDITY_DAYS


# ==================================================================
# Drone
# ==================================================================

class Drone:
    """
    Represents a single UAV node in the swarm (Leader or Member).

    Holds identity, cryptographic credentials, per-peer session
    keys, and the leader-election telemetry (battery, trust,
    signal, CPU) used by LeaderElection.
    """

    def __init__(
        self,
        drone_id: str,
        role: str = "member",
        authorized: bool = False,
        certificate: Optional[x509.Certificate] = None,
        private_key: Optional[EllipticCurvePrivateKey] = None,
        public_key: Optional[EllipticCurvePublicKey] = None,
        session_keys: Optional[Dict[str, bytes]] = None,
        battery: float = 100.0,
        trust_score: float = 100.0,
        signal_quality: float = 100.0,
        cpu_capability: float = 100.0,
        online: bool = True,
        x: float = 0.0,
        y: float = 0.0,
        velocity_x: float = 0.0,
        velocity_y: float = 0.0,
    ):
        # --------------------------------------------------
        # Basic Drone Information
        # --------------------------------------------------
        self.drone_id = drone_id
        self.role = role

        # --------------------------------------------------
        # Authentication Status
        # --------------------------------------------------
        self.authorized = authorized

        # --------------------------------------------------
        # Cryptographic Credentials (protected/encapsulated)
        # --------------------------------------------------
        self._certificate = certificate
        self._private_key = private_key
        self._public_key = public_key

        # --------------------------------------------------
        # Session Keys (protected/encapsulated)
        # --------------------------------------------------
        self._session_keys: Dict[str, bytes] = (
            dict(session_keys) if session_keys else {}
        )

        # --------------------------------------------------
        # Leader Election Parameters
        # --------------------------------------------------
        self.battery = battery
        self.trust_score = trust_score
        self.signal_quality = signal_quality
        self.cpu_capability = cpu_capability

        # --------------------------------------------------
        # Availability
        # --------------------------------------------------
        self.online = online

        # --------------------------------------------------
        # Simulation Position / Movement
        # --------------------------------------------------
        self.x = x
        self.y = y
        self.velocity_x = velocity_x
        self.velocity_y = velocity_y

    # ==================================================
    # Encapsulated Cryptographic Credentials
    # ==================================================

    @property
    def certificate(self) -> Optional[x509.Certificate]:
        return self._certificate

    @certificate.setter
    def certificate(self, value: Optional[x509.Certificate]):
        self._certificate = value

    @property
    def private_key(self) -> Optional[EllipticCurvePrivateKey]:
        return self._private_key

    @private_key.setter
    def private_key(self, value: Optional[EllipticCurvePrivateKey]):
        self._private_key = value

    @property
    def public_key(self) -> Optional[EllipticCurvePublicKey]:
        return self._public_key

    @public_key.setter
    def public_key(self, value: Optional[EllipticCurvePublicKey]):
        self._public_key = value

    @property
    def session_keys(self) -> Dict[str, bytes]:
        """Read-only view of the session-key store. Use the
        set_session_key/get_session_key/remove_session_key/
        clear_session_keys methods to mutate it."""
        return self._session_keys

    # ==================================================
    # Authentication Check
    # ==================================================

    def is_authenticated(self):
        return self.authorized

    # ==================================================
    # Session Key Management (abstraction over the store)
    # ==================================================

    def set_session_key(self, peer_id: str, session_key: bytes):
        """Store a session key for a specific communication partner."""
        self._session_keys[peer_id] = session_key

    def get_session_key(self, peer_id: str) -> Optional[bytes]:
        """Return the session key associated with a specific
        communication partner."""
        return self._session_keys.get(peer_id)

    def remove_session_key(self, peer_id: str):
        """Remove a session key associated with a communication
        partner."""
        self._session_keys.pop(peer_id, None)

    def clear_session_keys(self):
        """Remove all stored session keys."""
        self._session_keys.clear()

    # ==================================================
    # Leader Election Score
    # ==================================================

    def election_score(
        self,
        battery_weight,
        trust_weight,
        signal_weight,
        cpu_weight,
    ):
        return (
            self.battery * battery_weight
            + self.trust_score * trust_weight
            + self.signal_quality * signal_weight
            + self.cpu_capability * cpu_weight
        )

    def __repr__(self):
        return f"Drone(drone_id={self.drone_id!r}, role={self.role!r})"


# ==================================================================
# BaseStation
# ==================================================================

class BaseStation:
    """
    Trusted Certificate Authority for the swarm.

    Generates its own ECC key pair, registers drones, and issues
    signed X.509 certificates binding each drone's identity to its
    public key.
    """

    def __init__(self, station_id: str):
        self._station_id = station_id

        # Base Station ECC key pair (protected/encapsulated)
        self._private_key = ec.generate_private_key(ec.SECP256R1())
        self._public_key = self._private_key.public_key()

        # Trusted database of registered drones (protected)
        self._registered_drones: Dict[str, Drone] = {}

    # ==================================================
    # Encapsulated Accessors
    # ==================================================

    @property
    def station_id(self) -> str:
        return self._station_id

    @property
    def private_key(self) -> EllipticCurvePrivateKey:
        return self._private_key

    @property
    def public_key(self) -> EllipticCurvePublicKey:
        return self._public_key

    @property
    def registered_drones(self) -> Dict[str, Drone]:
        """Direct reference to the trusted-drone registry (kept
        mutable so callers such as the dashboard can still
        `.pop()` entries exactly as before)."""
        return self._registered_drones

    # ==================================================
    # Drone Registration & Certificate Issuance
    # ==================================================

    def register_drone(self, drone: Drone):

        print(f"[BS] Registering {drone.drone_id}...")

        # 1. Generate ECC key pair for the drone
        drone.private_key = ec.generate_private_key(ec.SECP256R1())
        drone.public_key = drone.private_key.public_key()

        # 2. Create certificate subject
        subject = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, drone.drone_id)
        ])

        # 3. Base Station acts as certificate issuer
        issuer = x509.Name([
            x509.NameAttribute(NameOID.COMMON_NAME, self._station_id)
        ])

        now = datetime.now(timezone.utc)

        # 4. Create and sign the drone certificate
        certificate = (
            x509.CertificateBuilder()
            .subject_name(subject)
            .issuer_name(issuer)
            .public_key(drone.public_key)
            .serial_number(x509.random_serial_number())
            .not_valid_before(now)
            .not_valid_after(
                now + timedelta(days=CERTIFICATE_VALIDITY_DAYS)
            )
            .sign(self._private_key, hashes.SHA256())
        )

        # 5. Store certificate in the drone
        drone.certificate = certificate

        # 6. Mark drone as authorized
        drone.authorized = True

        # 7. Add drone to trusted database
        self._registered_drones[drone.drone_id] = drone

        print(f"[BS] {drone.drone_id} registered successfully.")

        return drone
