"""
SwarmAuth - Simulation & Metrics Layer
=========================================

Consolidates:

    - SwarmSimulation     : lightweight 2D swarm formation model
                             used to drive the Tkinter dashboard's
                             canvas.
    - LeaderElection       : weighted-score leader election / deputy
                             hand-off logic.
    - MetricsCollector      : running security/performance counters
                             used by the traffic/attack evaluation.
    - PerformanceEvaluator  : timing measurements + CSV export used
                             by the main simulation run.

Note on SwarmSimulation
-------------------------
The Tkinter dashboard reads and directly mutates
``SwarmSimulation.drones`` (a plain dict) and
``SwarmSimulation.leader_id`` (e.g. ``self.simulation.leader_id =
new_id``) in several places. Those two attributes are therefore
kept as ordinary public attributes, exactly as in the original
implementation, so the dashboard's behavior is 100% unchanged.
Everything else that is purely internal bookkeeping keeps the
original protected (``_method``) naming.
"""

import math
from statistics import mean


# ==================================================================
# SwarmSimulation
# ==================================================================

class SwarmSimulation:

    MAX_DRONES = 10

    def __init__(self, width=900, height=600):

        self.width = width
        self.height = height

        self.time = 0.0

        # NOTE: kept public and directly mutable - the dashboard
        # reads/writes this dict and this id directly (e.g. during
        # instant leader hand-off), so it cannot be hidden behind a
        # read-only property without changing dashboard behavior.
        self.drones = {}
        self.leader_id = None

    # ==================================================
    # Drone Management
    # ==================================================

    def add_drone(self, drone_id, role="member"):

        if len(self.drones) >= self.MAX_DRONES:
            return False

        if drone_id in self.drones:
            return False

        self.drones[drone_id] = {
            "role": role,
            "x": self.width / 2,
            "y": self.height / 2,
            "online": True,
            "authenticated": False,
        }

        if role == "leader":

            if self.leader_id is not None:
                return False

            self.leader_id = drone_id

        self._arrange_drones()

        return True

    # ==================================================
    # Remove Drone
    # ==================================================

    def remove_drone(self, drone_id):

        if drone_id not in self.drones:
            return False

        if drone_id == self.leader_id:
            self.leader_id = None

        del self.drones[drone_id]

        self._arrange_drones()

        return True

    # ==================================================
    # Set Leader
    # ==================================================

    def set_leader(self, drone_id):

        if drone_id not in self.drones:
            return False

        if self.leader_id in self.drones:
            self.drones[self.leader_id]["role"] = "member"

        self.drones[drone_id]["role"] = "leader"
        self.leader_id = drone_id

        self._arrange_drones()

        return True

    # ==================================================
    # Arrange Swarm
    # ==================================================

    def _arrange_drones(self):

        if self.leader_id is None:
            return

        leader = self.drones[self.leader_id]

        leader["x"] = self.width / 2
        leader["y"] = self.height / 2

        members = [
            drone_id
            for drone_id in self.drones
            if drone_id != self.leader_id
        ]

        count = len(members)

        if count == 0:
            return

        radius = 180

        for index, drone_id in enumerate(members):

            angle = 2 * math.pi * index / count

            self.drones[drone_id]["x"] = (
                leader["x"] + radius * math.cos(angle)
            )

            self.drones[drone_id]["y"] = (
                leader["y"] + radius * math.sin(angle)
            )

    # ==================================================
    # Simulation Movement
    # ==================================================

    def update(self, delta_time=0.05):

        if self.leader_id is None:
            return

        self.time += delta_time

        self._move_leader()
        self._move_members()

    # ==================================================
    # Move Leader
    # ==================================================

    def _move_leader(self):

        leader = self.drones.get(self.leader_id)

        if leader is None:
            return

        center_x = self.width / 2
        center_y = self.height / 2

        radius_x = 230
        radius_y = 150

        target_x = center_x + radius_x * math.cos(self.time * 0.35)
        target_y = center_y + radius_y * math.sin(self.time * 0.35)

        leader["x"] += (target_x - leader["x"]) * 0.03
        leader["y"] += (target_y - leader["y"]) * 0.03

    # ==================================================
    # Move Members
    # ==================================================

    def _move_members(self):

        leader = self.drones.get(self.leader_id)

        if leader is None:
            return

        members = [
            drone_id
            for drone_id in self.drones
            if drone_id != self.leader_id
        ]

        count = len(members)

        if count == 0:
            return

        radius = 180

        for index, drone_id in enumerate(members):

            drone = self.drones[drone_id]

            angle = 2 * math.pi * index / count

            target_x = leader["x"] + radius * math.cos(angle)
            target_y = leader["y"] + radius * math.sin(angle)

            # Natural formation movement

            target_x += math.sin(self.time * 1.5 + index) * 15
            target_y += math.cos(self.time * 1.3 + index) * 15

            drone["x"] += (target_x - drone["x"]) * 0.04
            drone["y"] += (target_y - drone["y"]) * 0.04

    # ==================================================
    # Authentication State
    # ==================================================

    def set_authenticated(self, drone_id, authenticated):

        if drone_id not in self.drones:
            return False

        self.drones[drone_id]["authenticated"] = authenticated

        return True

    # ==================================================
    # Accessors
    # ==================================================

    def get_drone(self, drone_id):
        return self.drones.get(drone_id)

    def get_drones(self):
        return {
            drone_id: drone.copy()
            for drone_id, drone in self.drones.items()
        }

    def get_position(self, drone_id):

        drone = self.drones.get(drone_id)

        if drone is None:
            return None

        return {"x": drone["x"], "y": drone["y"]}

    def drone_count(self):
        return len(self.drones)


# ==================================================================
# LeaderElection
# ==================================================================

class LeaderElection:
    """
    Weighted-score leader election with an optional pre-designated
    Deputy for instant hand-off.
    """

    def __init__(self):

        # Weights used to calculate the election score.
        # The total weight = 1.0
        # (protected + exposed via read-only properties)
        self._battery_weight = 0.30
        self._trust_weight = 0.30
        self._signal_weight = 0.20
        self._cpu_weight = 0.20

    @property
    def battery_weight(self):
        return self._battery_weight

    @property
    def trust_weight(self):
        return self._trust_weight

    @property
    def signal_weight(self):
        return self._signal_weight

    @property
    def cpu_weight(self):
        return self._cpu_weight

    # ==================================================
    # Calculate Candidate Score
    # ==================================================

    def calculate_score(self, drone):
        return drone.election_score(
            battery_weight=self._battery_weight,
            trust_weight=self._trust_weight,
            signal_weight=self._signal_weight,
            cpu_weight=self._cpu_weight,
        )

    # ==================================================
    # Display Candidate Information
    # ==================================================

    def display_candidate(self, drone):

        score = self.calculate_score(drone)

        print(
            f"{drone.drone_id:<8} | "
            f"Battery: {drone.battery:6.2f} | "
            f"Trust: {drone.trust_score:6.2f} | "
            f"Signal: {drone.signal_quality:6.2f} | "
            f"CPU: {drone.cpu_capability:6.2f} | "
            f"Score: {score:6.2f}"
        )

    # ==================================================
    # SCENARIO 2 - Designate Standby Deputy Leader
    # ==================================================
    #
    # Computed continuously, BEFORE any failure happens,
    # from the same weighted score used for elections. This
    # is what lets handle_leader_failure() perform an
    # instant handoff instead of recomputing everything at
    # failure time.
    # ==================================================

    def designate_deputy(self, current_leader, members):

        candidates = [
            drone
            for drone in members
            if (
                drone is not current_leader
                and getattr(drone, "online", False)
                and getattr(drone, "authorized", False)
            )
        ]

        if not candidates:
            return None

        return max(candidates, key=self.calculate_score)

    # ==================================================
    # SCENARIO 2 / SCENARIO 1 - Leader Failure Recovery
    # ==================================================
    #
    # Two-stage recovery:
    #   1) If a pre-designated, still-online Deputy exists,
    #      hand over to it INSTANTLY - no recomputation.
    #   2) Otherwise fall back to the full weighted-score
    #      election over all available candidates.
    #   3) If there are no candidates at all, enter Safe
    #      Mode (no new Leader).
    #
    # Returns (new_leader_or_None, recovery_mode) where
    # recovery_mode is one of:
    #   "INSTANT_HANDOFF", "FULL_ELECTION",
    #   "NO_CANDIDATES_FAILSAFE"
    # ==================================================

    def handle_leader_failure(self, current_leader, members, deputy=None):

        current_leader.online = False
        current_leader.authorized = False

        if (
            deputy is not None
            and deputy is not current_leader
            and getattr(deputy, "online", False)
            and getattr(deputy, "authorized", False)
        ):

            deputy.role = "leader"
            deputy.authorized = True

            for drone in members:
                if drone is not deputy:
                    drone.role = "member"

            return deputy, "INSTANT_HANDOFF"

        candidates = [
            drone
            for drone in members
            if (drone is not current_leader and getattr(drone, "online", False))
        ]

        if not candidates:
            return None, "NO_CANDIDATES_FAILSAFE"

        new_leader = max(candidates, key=self.calculate_score)

        for drone in candidates:
            drone.role = "member"

        new_leader.role = "leader"
        new_leader.authorized = True

        return new_leader, "FULL_ELECTION"

    # ==================================================
    # Select New Leader
    # ==================================================

    def elect_new_leader(self, current_leader, members):

        print("\n")
        print("=" * 70)
        print("              LEADER FAILURE & RE-ELECTION")
        print("=" * 70)

        # --------------------------------------------------
        # Step 1: Simulate Leader Failure
        # --------------------------------------------------

        print(f"\n[FAILURE] Current Leader {current_leader.drone_id} has failed.")

        current_leader.online = False
        current_leader.authorized = False

        print(f"[FAILURE] {current_leader.drone_id}: OFFLINE")

        # --------------------------------------------------
        # Step 2: Identify Available Candidates
        # --------------------------------------------------

        candidates = [drone for drone in members if drone.online]

        if not candidates:
            print("[X] No available candidates for leader election.")
            return None

        print(
            f"\n[ELECTION] "
            f"{len(candidates)} member drones "
            "are available as candidates."
        )

        # --------------------------------------------------
        # Step 3: Evaluate Candidates
        # --------------------------------------------------

        print("\nCandidate Evaluation:")
        print("-" * 70)

        print(
            f"{'Drone':<8} | "
            f"{'Battery':<10} | "
            f"{'Trust':<10} | "
            f"{'Signal':<10} | "
            f"{'CPU':<10} | "
            f"{'Score':<10}"
        )

        print("-" * 70)

        for candidate in candidates:
            self.display_candidate(candidate)

        print("-" * 70)

        # --------------------------------------------------
        # Step 4: Select Highest Scoring Candidate
        # --------------------------------------------------

        new_leader = max(candidates, key=self.calculate_score)
        winning_score = self.calculate_score(new_leader)

        # --------------------------------------------------
        # Step 5: Assign New Leader Role
        # --------------------------------------------------

        for drone in candidates:
            drone.role = "member"

        new_leader.role = "leader"
        new_leader.authorized = True

        print(f"\n[+] New Leader Selected: {new_leader.drone_id}")
        print(f"[+] Election Score: {winning_score:.2f}")
        print(f"[+] {new_leader.drone_id} is now the Leader Drone.")

        # --------------------------------------------------
        # Election Result
        # --------------------------------------------------

        print("\nElection Result:")
        print(f"Old Leader : {current_leader.drone_id}")
        print(f"New Leader : {new_leader.drone_id}")
        print("Status     : SUCCESS")

        print("=" * 70)

        return new_leader


# ==================================================================
# MetricsCollector
# ==================================================================

class MetricsCollector:
    """
    Running security/performance counters for a single evaluation
    pass (authentication success rate, latency, packet delivery,
    attack detection, and communication overhead).
    """

    def __init__(self):

        # ==================================================
        # Authentication
        # ==================================================

        self._authentication_attempts = 0
        self._authentication_successes = 0
        self._authentication_latencies = []

        # ==================================================
        # Authentication Communication
        # ==================================================

        self._authentication_overhead_bytes = 0

        # ==================================================
        # Packet Delivery
        # ==================================================

        self._packets_sent = 0
        self._packets_delivered = 0

        # ==================================================
        # Application Communication
        # ==================================================

        self._baseline_bytes = 0
        self._secure_bytes = 0

        # ==================================================
        # Attack Detection
        # ==================================================

        self._attack_attempts = 0
        self._attacks_detected = 0

    # ==================================================
    # Encapsulated read-only accessors used externally
    # (e.g. by the traffic evaluator for direct byte totals)
    # ==================================================

    @property
    def baseline_bytes(self):
        return self._baseline_bytes

    @property
    def secure_bytes(self):
        return self._secure_bytes

    # ==================================================
    # Authentication
    # ==================================================

    def record_authentication(self, success, latency_ms):

        self._authentication_attempts += 1
        self._authentication_latencies.append(latency_ms)

        if success:
            self._authentication_successes += 1

    # ==================================================
    # Authentication Overhead
    # ==================================================

    def record_authentication_overhead(self, bytes_count):
        self._authentication_overhead_bytes += bytes_count

    # ==================================================
    # Packet Metrics
    # ==================================================

    def record_packet(self, delivered):

        self._packets_sent += 1

        if delivered:
            self._packets_delivered += 1

    # ==================================================
    # Baseline Communication
    # ==================================================

    def record_baseline_communication(self, bytes_count):
        self._baseline_bytes += bytes_count

    # ==================================================
    # Secure Communication
    # ==================================================

    def record_secure_communication(self, bytes_count):
        self._secure_bytes += bytes_count

    # ==================================================
    # Attack Detection
    # ==================================================

    def record_attack(self, detected):

        self._attack_attempts += 1

        if detected:
            self._attacks_detected += 1

    # ==================================================
    # Authentication Success Rate
    # ==================================================

    def authentication_success_rate(self):

        if self._authentication_attempts == 0:
            return 0.0

        return (
            self._authentication_successes / self._authentication_attempts
        ) * 100

    # ==================================================
    # Authentication Latency
    # ==================================================

    def average_authentication_latency(self):

        if not self._authentication_latencies:
            return 0.0

        return mean(self._authentication_latencies)

    # ==================================================
    # Packet Delivery Ratio
    # ==================================================

    def packet_delivery_ratio(self):

        if self._packets_sent == 0:
            return 0.0

        return (self._packets_delivered / self._packets_sent) * 100

    # ==================================================
    # Authentication Communication Overhead
    # ==================================================

    def communication_overhead_bytes(self):
        return self._authentication_overhead_bytes

    # ==================================================
    # Authentication Communication Overhead Percentage
    # ==================================================

    def communication_overhead_percentage(self):

        if self._baseline_bytes == 0:
            return 0.0

        return (
            self._authentication_overhead_bytes / self._baseline_bytes
        ) * 100

    # ==================================================
    # Attack Detection Rate
    # ==================================================

    def attack_detection_rate(self):

        if self._attack_attempts == 0:
            return 0.0

        return (self._attacks_detected / self._attack_attempts) * 100

    # ==================================================
    # Final Results
    # ==================================================

    def get_results(self):

        return {
            "Authentication Success Rate": round(
                self.authentication_success_rate(), 2
            ),
            "Average Authentication Latency": round(
                self.average_authentication_latency(), 4
            ),
            "Authentication Communication Overhead": (
                self.communication_overhead_bytes()
            ),
            "Packet Delivery Ratio": round(
                self.packet_delivery_ratio(), 2
            ),
            "Attack Detection Rate": round(
                self.attack_detection_rate(), 2
            ),
            "Communication Overhead Percentage": round(
                self.communication_overhead_percentage(), 2
            ),
            "Baseline Communication Bytes": self._baseline_bytes,
            "Secure Communication Bytes": self._secure_bytes,
        }

    # ==================================================
    # Display Results
    # ==================================================

    def display_results(self):

        results = self.get_results()

        print("\n")
        print("=" * 70)
        print("                    FINAL SECURITY METRICS")
        print("=" * 70)

        print(
            f"Authentication Success Rate       : "
            f"{results['Authentication Success Rate']:.2f}%"
        )

        print(
            f"Average Authentication Latency   : "
            f"{results['Average Authentication Latency']:.4f} ms"
        )

        print(
            f"Authentication Communication "
            f"Overhead                         : "
            f"{results['Authentication Communication Overhead']} bytes"
        )

        print(
            f"Packet Delivery Ratio             : "
            f"{results['Packet Delivery Ratio']:.2f}%"
        )

        print(
            f"Attack Detection Rate             : "
            f"{results['Attack Detection Rate']:.2f}%"
        )

        print("=" * 70)


# ==================================================================
# PerformanceEvaluator
# ==================================================================

class PerformanceEvaluator:
    """
    Timing measurements collected across a simulation run, with
    summary statistics and CSV export.
    """

    def __init__(self):
        self._results = []

    # ==================================================
    # Record a Measurement
    # ==================================================

    def record(self, metric, value, unit="ms", category="Performance"):

        self._results.append({
            "category": category,
            "metric": metric,
            "value": round(value, 4),
            "unit": unit,
        })

    # ==================================================
    # Calculate Statistics
    # ==================================================

    def statistics(self, metric):

        values = [
            result["value"]
            for result in self._results
            if result["metric"] == metric
        ]

        if not values:
            return None

        return {
            "count": len(values),
            "average": mean(values),
            "minimum": min(values),
            "maximum": max(values),
        }

    # ==================================================
    # Display Results
    # ==================================================

    def display_results(self):

        print("\n")
        print("=" * 70)
        print("                 PERFORMANCE EVALUATION")
        print("=" * 70)

        if not self._results:
            print("[X] No performance measurements available.")
            return

        print(
            f"{'Category':<20}"
            f"{'Metric':<30}"
            f"{'Value':>10}"
            f" {'Unit':<8}"
        )

        print("-" * 70)

        for result in self._results:

            print(
                f"{result['category']:<20}"
                f"{result['metric']:<30}"
                f"{result['value']:>10.4f}"
                f" {result['unit']:<8}"
            )

        print("-" * 70)

    # ==================================================
    # Display Statistics
    # ==================================================

    def display_statistics(self):

        print("\n")
        print("=" * 70)
        print("                 PERFORMANCE STATISTICS")
        print("=" * 70)

        metrics = sorted(set(result["metric"] for result in self._results))

        for metric in metrics:

            stats = self.statistics(metric)

            if stats is None:
                continue

            print(f"\nMetric: {metric}")
            print(f"  Samples : {stats['count']}")
            print(f"  Average : {stats['average']:.4f} ms")
            print(f"  Minimum : {stats['minimum']:.4f} ms")
            print(f"  Maximum : {stats['maximum']:.4f} ms")

    # ==================================================
    # Export Results to CSV
    # ==================================================

    def export_csv(self, filename="performance_results.csv"):

        if not self._results:
            print("[PERF] No results to export.")
            return False

        try:
            import csv
            import os

            with open(filename, "w", newline="", encoding="utf-8") as file:

                writer = csv.DictWriter(
                    file,
                    fieldnames=["category", "metric", "value", "unit"],
                )

                writer.writeheader()
                writer.writerows(self._results)

            print(f"\n[PERF] Results exported to: {os.path.abspath(filename)}")

            return True

        except Exception as error:
            print(f"[PERF] Failed to export results: {error}")
            return False
