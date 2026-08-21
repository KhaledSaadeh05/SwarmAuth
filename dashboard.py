import time
import tkinter as tk
from tkinter import messagebox
from tkinter import filedialog
from datetime import datetime

from cryptography.hazmat.primitives.asymmetric import ec

from models import Drone, BaseStation
from security import (
    AuthenticationProtocol,
    SecureKeyExchangeProtocol,
    SecureCommunication,
)
from attacks import UnauthorizedDroneTest, ReplayAttackTest, MITMAttackTest
from simulation import SwarmSimulation, LeaderElection


# ============================================================
# SWARMAUTH
# Military Drone Swarm Authentication & Security
# Desktop Dashboard
# ============================================================

APP_TITLE = "SwarmAuth - Military Drone Swarm Authentication & Security"

WINDOW_WIDTH = 1480
WINDOW_HEIGHT = 900
MAX_DRONES = 10

BG = "#07111f"
PANEL = "#0d1b2a"
PANEL_DARK = "#091522"
CANVAS_BG = "#040b13"

TEXT = "#e5e7eb"
SECONDARY = "#94a3b8"
MUTED = "#64748b"

LEADER = "#facc15"
MEMBER = "#22d3ee"

SUCCESS = "#22c55e"
WARNING = "#f59e0b"
DANGER = "#ef4444"
PURPLE = "#a78bfa"
STATION = "#2dd4bf"
ROGUE = "#fb923c"

LINE = "#334155"
BUTTON = "#17283b"
BUTTON_ACTIVE = "#263b52"


class SwarmAuthDashboard:
    """
    Graphical control and monitoring interface for SwarmAuth.

    The dashboard is intentionally connected to the project's
    real security classes instead of implementing a second,
    unrelated security system.
    """

    def __init__(self, root):

        self.root = root

        # ----------------------------------------------------
        # Window
        # ----------------------------------------------------

        self.root.title(APP_TITLE)
        self.root.geometry(
            f"{WINDOW_WIDTH}x{WINDOW_HEIGHT}"
        )
        self.root.minsize(1200, 780)
        self.root.configure(bg=BG)

        # ----------------------------------------------------
        # Runtime state
        # ----------------------------------------------------

        self.running = True
        self.selected_drone = None
        self.next_drone_number = 1
        self.auth_in_progress = False
        self.auth_protection_enabled = True

        self.events = []
        self.authentication_latency = {}
        self.election_history = []
        self.withdrawn_leaders = []

        # ----------------------------------------------------
        # PROJECT LEADER-ELECTION PARAMETERS
        #
        # These are the same candidate values used by the
        # project's main simulation. They are intentionally
        # NOT based on UAV number order.
        #
        # Score:
        #   Battery 30%
        #   Trust   30%
        #   Signal  20%
        #   CPU     20%
        # ----------------------------------------------------
        self.election_parameters = {
            "UAV-02": (82, 96, 88, 90),
            "UAV-03": (91, 89, 94, 85),
            "UAV-04": (76, 98, 91, 95),
            "UAV-05": (88, 92, 87, 88),
            "UAV-06": (95, 85, 90, 82),
            "UAV-07": (79, 94, 96, 91),
            "UAV-08": (87, 90, 89, 97),
            "UAV-09": (93, 87, 92, 86),
            "UAV-10": (84, 95, 93, 89),
        }

        self.attack_results = {
            "Unauthorized Node": "NOT RUN",
            "Replay Attack": "NOT RUN",
            "Impersonation Attack": "NOT RUN",
            "MITM Attack": "NOT RUN",
        }

        self.attack_visual_active = False
        self.attack_visual_job = None
        self.attack_visual_name = None
        self.attack_visual_step = 0

        self.attack_details = {
            "Unauthorized Node": "Registration + certificate verification",
            "Replay Attack": "Nonce / replay protection",
            "Impersonation Attack": "Certificate-public-key binding",
            "MITM Attack": "STS: signed ephemeral ECDH keys",
        }

        # Live attack visualization state.
        self.attack_visual_active = False
        self.attack_visual_job = None
        self.attack_visual_name = None
        self.attack_visual_step = 0
        self.selected_attack = None
        self.attack_sequence_running = False

        self.auth_state = self.default_auth_state()

        # ----------------------------------------------------
        # Real security engine
        # ----------------------------------------------------
        #
        # Declared here (even though the real objects are
        # built in create_security_engine()) so these are
        # recognized as attributes owned by __init__.

        self.base_station = None
        self.authentication = None
        self.key_exchange = None
        self.secure_communication = None

        self.create_security_engine()

        # ----------------------------------------------------
        # Interface
        # ----------------------------------------------------

        self.build_interface()

        self.update_auth_panel()
        self.update_attack_panel()

        self.add_event(
            "[SYSTEM] SwarmAuth Dashboard initialized.",
            "info"
        )

        self.add_event(
            "[SYSTEM] Initial swarm size: 0 UAVs.",
            "info"
        )

        self.update_dashboard()

    # ========================================================
    # SECURITY ENGINE
    # ========================================================

    def create_security_engine(self):

        self.base_station = BaseStation("BS-01")

        self.authentication = AuthenticationProtocol(
            self.base_station
        )

        # STS-secured ECDH key exchange (signs ephemeral keys
        # with the certified long-term private key). Closes
        # the MITM key-substitution gap of a plain ECDH
        # exchange.
        self.key_exchange = SecureKeyExchangeProtocol()

        self.secure_communication = SecureCommunication()

        # Scenario 2 (Deputy / Backup Leader) state.
        self.deputy_leader_id = None
        self.last_recovery_mode = None

        # Real cryptographic Drone objects.
        self.security_drones = {}

        # Visual / movement simulation.
        self.simulation = SwarmSimulation(
            width=920,
            height=600
        )

        # Scenario 2 (Deputy / Backup Leader) state.
        self.deputy_leader_id = None
        self.last_recovery_mode = None

    def default_auth_state(self):

        return {
            "member": "NONE",
            "leader": "NONE",
            "certificate": "WAITING",
            "challenge": "WAITING",
            "response": "WAITING",
            "signature": "WAITING",
            "mutual": "NOT AUTHENTICATED",
            "session": "NOT ESTABLISHED",
            "latency": 0.0,
        }

    # ========================================================
    # UI - MAIN
    # ========================================================

    def build_interface(self):

        self.build_header()
        self.build_statistics()

        body = tk.Frame(
            self.root,
            bg=BG
        )
        body.pack(
            fill="both",
            expand=True,
            padx=14,
            pady=(0, 8)
        )

        self.build_visualization(body)
        self.build_controls(body)

        self.build_event_log()

    # ========================================================
    # HEADER
    # ========================================================

    def build_header(self):

        header = tk.Frame(
            self.root,
            bg=PANEL_DARK,
            height=72
        )
        header.pack(fill="x")
        header.pack_propagate(False)

        tk.Label(
            header,
            text="SWARMAUTH",
            bg=PANEL_DARK,
            fg=TEXT,
            font=("Segoe UI", 25, "bold")
        ).pack(
            side="left",
            padx=(24, 14)
        )

        tk.Label(
            header,
            text=(
                "Military Drone Swarm Authentication "
                "& Security"
            ),
            bg=PANEL_DARK,
            fg=SECONDARY,
            font=("Segoe UI", 11)
        ).pack(side="left")

        self.leader_status = tk.Label(
            header,
            text="LEADER: NONE",
            bg=PANEL_DARK,
            fg=LEADER,
            font=("Segoe UI", 12, "bold")
        )
        self.leader_status.pack(
            side="right",
            padx=25
        )

    # ========================================================
    # STATISTICS
    # ========================================================

    def build_statistics(self):

        frame = tk.Frame(
            self.root,
            bg=BG,
            height=74
        )
        frame.pack(
            fill="x",
            padx=14,
            pady=9
        )
        frame.pack_propagate(False)

        self.total_stat = self.make_stat(
            frame,
            "TOTAL UAVs\n0 / 10"
        )

        self.online_stat = self.make_stat(
            frame,
            "ONLINE\n0"
        )

        self.auth_stat = self.make_stat(
            frame,
            "AUTHENTICATED\n0"
        )

        self.attack_stat = self.make_stat(
            frame,
            "ATTACKS BLOCKED\n0 / 4"
        )

        self.security_stat = self.make_stat(
            frame,
            "SECURITY STATUS\nREADY"
        )

    def make_stat(self, parent, text):

        label = tk.Label(
            parent,
            text=text,
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI", 10, "bold"),
            width=21,
            height=3
        )

        label.pack(
            side="left",
            padx=4
        )

        return label

    # ========================================================
    # VISUALIZATION
    # ========================================================

    def build_visualization(self, parent):

        frame = tk.Frame(
            parent,
            bg=PANEL,
            highlightbackground="#1e293b",
            highlightthickness=1
        )

        frame.pack(
            side="left",
            fill="both",
            expand=True,
            padx=(0, 10)
        )

        tk.Label(
            frame,
            text="LIVE SWARM VISUALIZATION",
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI", 13, "bold")
        ).pack(
            anchor="w",
            padx=14,
            pady=9
        )

        self.canvas = tk.Canvas(
            frame,
            bg=CANVAS_BG,
            highlightthickness=0
        )

        self.canvas.pack(
            fill="both",
            expand=True,
            padx=9,
            pady=(0, 9)
        )

        self.canvas.bind(
            "<Button-1>",
            self.select_drone
        )

    # ========================================================
    # CONTROL PANEL
    # ========================================================

    def build_controls(self, parent):

        # Compact right-side control panel inspired by the
        # reference dashboard, while preserving the real
        # SwarmAuth security implementation.
        outer = tk.Frame(
            parent,
            bg=PANEL,
            width=365
        )

        outer.pack(
            side="right",
            fill="y"
        )

        outer.pack_propagate(False)

        # ----------------------------------------------------
        # SCROLLABLE CONTENT
        # ----------------------------------------------------
        #
        # This panel previously had no scrollbar at all: on a
        # shorter window its content (all the way down to the
        # ATTACKS section) was simply clipped by the bottom of
        # the window with no way to reach it. A Canvas +
        # Scrollbar makes the whole panel scrollable instead,
        # so every section stays reachable regardless of
        # window size.

        scroll_canvas = tk.Canvas(
            outer,
            bg=PANEL,
            highlightthickness=0
        )

        scrollbar = tk.Scrollbar(
            outer,
            orient="vertical",
            command=scroll_canvas.yview
        )

        scroll_canvas.configure(
            yscrollcommand=scrollbar.set
        )

        scrollbar.pack(
            side="right",
            fill="y"
        )

        scroll_canvas.pack(
            side="left",
            fill="both",
            expand=True
        )

        self.control_scroll_canvas = scroll_canvas

        frame = tk.Frame(
            scroll_canvas,
            bg=PANEL
        )

        frame_window = scroll_canvas.create_window(
            (0, 0),
            window=frame,
            anchor="nw"
        )

        def _on_frame_configure(event):

            scroll_canvas.configure(
                scrollregion=scroll_canvas.bbox("all")
            )

        frame.bind(
            "<Configure>",
            _on_frame_configure
        )

        def _on_canvas_configure(event):

            scroll_canvas.itemconfig(
                frame_window,
                width=event.width
            )

        scroll_canvas.bind(
            "<Configure>",
            _on_canvas_configure
        )

        def _on_mousewheel(event):

            scroll_canvas.yview_scroll(
                int(-1 * (event.delta / 120)),
                "units"
            )

        def _on_mousewheel_linux_up(event):
            scroll_canvas.yview_scroll(-1, "units")

        def _on_mousewheel_linux_down(event):
            scroll_canvas.yview_scroll(1, "units")

        def _bind_wheel(event):
            scroll_canvas.bind_all(
                "<MouseWheel>",
                _on_mousewheel
            )
            scroll_canvas.bind_all(
                "<Button-4>",
                _on_mousewheel_linux_up
            )
            scroll_canvas.bind_all(
                "<Button-5>",
                _on_mousewheel_linux_down
            )

        def _unbind_wheel(event):
            scroll_canvas.unbind_all("<MouseWheel>")
            scroll_canvas.unbind_all("<Button-4>")
            scroll_canvas.unbind_all("<Button-5>")

        # Only capture the scroll wheel while the cursor is
        # actually over this panel, so it doesn't hijack
        # scrolling anywhere else in the app.
        scroll_canvas.bind("<Enter>", _bind_wheel)
        scroll_canvas.bind("<Leave>", _unbind_wheel)

        tk.Label(
            frame,
            text="SWARM CONTROL",
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI", 12, "bold")
        ).pack(
            anchor="w",
            padx=13,
            pady=(10, 5)
        )

        # ----------------------------------------------------
        # SWARM MANAGEMENT
        # ----------------------------------------------------

        self.section(frame, "SWARM MANAGEMENT")

        top_grid = tk.Frame(frame, bg=PANEL)
        top_grid.pack(fill="x", padx=11, pady=1)

        self.small_button(
            top_grid,
            "+ Add Leader",
            self.add_leader,
            0,
            0
        )

        self.small_button(
            top_grid,
            "+ Add Member",
            self.add_member,
            0,
            1
        )

        self.small_button(
            top_grid,
            "Remove Selected",
            self.remove_selected,
            1,
            0
        )

        self.small_button(
            top_grid,
            "Reset Simulation",
            self.reset_swarm,
            1,
            1
        )

        top_grid.grid_columnconfigure(0, weight=1)
        top_grid.grid_columnconfigure(1, weight=1)

        # ----------------------------------------------------
        # MISSION CONTROL
        # ----------------------------------------------------

        self.section(frame, "MISSION CONTROL")

        mission_grid = tk.Frame(frame, bg=PANEL)
        mission_grid.pack(fill="x", padx=11, pady=1)

        self.small_button(
            mission_grid,
            "Broadcast Mission",
            self.broadcast_mission,
            0,
            0
        )

        self.small_button(
            mission_grid,
            "Secure Message",
            self.send_secure_message,
            0,
            1
        )

        mission_grid.grid_columnconfigure(0, weight=1)
        mission_grid.grid_columnconfigure(1, weight=1)

        # ----------------------------------------------------
        # AUTHENTICATION
        # ----------------------------------------------------

        self.section(frame, "AUTHENTICATION")

        self.button(
            frame,
            "Authenticate Selected UAV",
            self.authenticate_selected
        )

        self.auth_panel = tk.Label(
            frame,
            text="Authentication idle.",
            bg=PANEL_DARK,
            fg=SECONDARY,
            justify="left",
            anchor="nw",
            font=("Consolas", 7),
            height=8,
            padx=8,
            pady=6
        )
        self.auth_panel.pack(
            fill="x",
            padx=11,
            pady=(1, 2)
        )

        # ----------------------------------------------------
        # LEADER / RECOVERY
        # ----------------------------------------------------

        self.section(frame, "LEADER / RECOVERY")

        tk.Label(
            frame,
            text=(
                "Scenario 1: weighted-score election.\n"
                "Scenario 2: instant handoff to a pre-"
                "designated Deputy, falls back to Scenario 1 "
                "if the Deputy is unavailable."
            ),
            bg=PANEL,
            fg=SECONDARY,
            font=("Segoe UI", 7),
            wraplength=335,
            justify="left"
        ).pack(
            anchor="w",
            padx=12,
            pady=(0, 3)
        )

        self.deputy_panel = tk.Label(
            frame,
            text=(
                "SCENARIO 2 - DEPUTY LEADER\n"
                "Deputy (standby): NONE\n"
                "Last recovery mode: N/A"
            ),
            bg=PANEL_DARK,
            fg=SECONDARY,
            justify="left",
            anchor="nw",
            font=("Consolas", 7),
            height=3,
            padx=8,
            pady=6
        )
        self.deputy_panel.pack(
            fill="x",
            padx=11,
            pady=(1, 2)
        )

        self.button(
            frame,
            "Simulate Scenario 1 (Full Election)",
            lambda: self.fail_leader_and_elect("scenario1")
        )

        self.button(
            frame,
            "Simulate Scenario 2 (Instant Handoff)",
            lambda: self.fail_leader_and_elect("scenario2")
        )

        # ----------------------------------------------------
        # ATTACKS - ALWAYS VISIBLE
        # ----------------------------------------------------

        self.section(frame, "ATTACKS")

        tk.Label(
            frame,
            text=(
                "Select an attack. The hostile path, target, "
                "protection and final result are shown live."
            ),
            bg=PANEL,
            fg=SECONDARY,
            font=("Segoe UI", 7),
            wraplength=335,
            justify="left"
        ).pack(
            anchor="w",
            padx=12,
            pady=(0, 3)
        )

        # Reference-style vertical attack list.
        self.make_attack_list_button(
            frame,
            "⚠  Unauthorized Node Injection",
            "Unauthorized Node",
            self.run_unauthorized_attack
        )

        self.make_attack_list_button(
            frame,
            "↻  Replay Attack",
            "Replay Attack",
            self.run_replay_attack
        )

        self.make_attack_list_button(
            frame,
            "◉  Impersonation Attack",
            "Impersonation Attack",
            self.run_impersonation_attack
        )

        self.make_attack_list_button(
            frame,
            "⇄  Man-in-the-Middle Attack",
            "MITM Attack",
            self.run_mitm_attack
        )

        self.button(
            frame,
            "RUN ALL FOUR ATTACKS",
            self.run_all_attacks,
            danger=True
        )

        self.attack_panel = tk.Label(
            frame,
            text=(
                "[--] Unauthorized Node : NOT RUN\n"
                "[--] Replay Attack     : NOT RUN\n"
                "[--] Impersonation     : NOT RUN\n"
                "[--] MITM              : NOT RUN"
            ),
            bg=PANEL_DARK,
            fg=SECONDARY,
            justify="left",
            anchor="nw",
            font=("Consolas", 7),
            height=6,
            padx=8,
            pady=6
        )
        self.attack_panel.pack(
            fill="x",
            padx=11,
            pady=(2, 2)
        )

        self.attack_detail_panel = tk.Label(
            frame,
            text=(
                "ATTACK DETAILS\n"
                "Select one of the four attacks above.\n"
                "The dashboard will show the target, attack path,\n"
                "defense mechanism, and final result."
            ),
            bg=PANEL_DARK,
            fg=SECONDARY,
            justify="left",
            anchor="nw",
            font=("Consolas", 7),
            height=7,
            padx=8,
            pady=6
        )
        self.attack_detail_panel.pack(
            fill="x",
            padx=11,
            pady=(2, 3)
        )

        # ----------------------------------------------------
        # AUTHENTICATION / SECURITY SWITCHES
        # ----------------------------------------------------

        self.section(frame, "SECURITY STATUS")

        tk.Label(
            frame,
            text=(
                "SCENARIO: click below to switch\n"
                "SwarmAuth protection ON/OFF, then\n"
                "run an attack to compare outcomes."
            ),
            bg=PANEL,
            fg=MUTED,
            justify="left",
            anchor="w",
            font=("Segoe UI", 7),
            wraplength=210
        ).pack(
            fill="x",
            padx=12,
            pady=(0, 3)
        )

        status_box = tk.Frame(
            frame,
            bg=PANEL_DARK
        )
        status_box.pack(
            fill="x",
            padx=11,
            pady=2
        )

        self.auth_switch = tk.Label(
            status_box,
            text="●  AUTHENTICATION ON",
            bg=PANEL_DARK,
            fg=SUCCESS,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2"
        )
        self.auth_switch.pack(
            anchor="w",
            padx=8,
            pady=(5, 1)
        )
        self.auth_switch.bind(
            "<Button-1>",
            lambda event: self.toggle_auth_protection()
        )

        self.challenge_switch = tk.Label(
            status_box,
            text="✓  CHALLENGE-RESPONSE READY",
            bg=PANEL_DARK,
            fg=SUCCESS,
            font=("Segoe UI", 8, "bold")
        )
        self.challenge_switch.pack(
            anchor="w",
            padx=8,
            pady=1
        )

        self.encryption_switch = tk.Label(
            status_box,
            text="✓  AES-GCM SECURE CHANNEL",
            bg=PANEL_DARK,
            fg=SUCCESS,
            font=("Segoe UI", 8, "bold")
        )
        self.encryption_switch.pack(
            anchor="w",
            padx=8,
            pady=(1, 5)
        )

        # ----------------------------------------------------
        # SIMULATION
        # ----------------------------------------------------

        self.pause_button = self.button(
            frame,
            "Pause Simulation",
            self.toggle_simulation
        )

    # ========================================================
    # UI HELPERS
    # ========================================================



    def small_button(
        self,
        parent,
        text,
        command,
        row,
        column
    ):

        btn = tk.Button(
            parent,
            text=text,
            command=command,
            bg=BUTTON,
            fg=TEXT,
            activebackground=BUTTON_ACTIVE,
            activeforeground="white",
            relief="flat",
            borderwidth=0,
            font=("Segoe UI", 7, "bold"),
            cursor="hand2"
        )

        btn.grid(
            row=row,
            column=column,
            sticky="ew",
            padx=2,
            pady=1,
            ipady=2
        )

        return btn

    def make_attack_list_button(
        self,
        parent,
        text,
        attack_name,
        command
    ):

        # Large, clearly identifiable attack controls.
        # Clicking one starts the visual attack sequence and
        # then executes the real security test.
        btn = tk.Button(
            parent,
            text=text,
            command=lambda: self.select_and_launch_attack(
                attack_name,
                command
            ),
            bg="#162536",
            fg=TEXT,
            activebackground="#3a1c23",
            activeforeground="#ffffff",
            relief="flat",
            borderwidth=0,
            anchor="w",
            font=("Segoe UI", 8, "bold"),
            cursor="hand2"
        )

        btn.pack(
            fill="x",
            padx=11,
            pady=1,
            ipady=4
        )

        return btn

    # ========================================================
    # UI HELPERS
    # ========================================================

    def section(self, parent, text):

        tk.Label(
            parent,
            text=text,
            bg=PANEL,
            fg=TEXT,
            font=("Segoe UI", 9, "bold")
        ).pack(
            anchor="w",
            padx=14,
            pady=(7, 3)
        )

    def button(
        self,
        parent,
        text,
        command,
        danger=False
    ):

        normal = (
            "#3a1c23"
            if danger
            else BUTTON
        )

        active = (
            "#5b202d"
            if danger
            else BUTTON_ACTIVE
        )

        btn = tk.Button(
            parent,
            text=text,
            command=command,
            bg=normal,
            fg=TEXT,
            activebackground=active,
            activeforeground="white",
            relief="flat",
            borderwidth=0,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2"
        )

        btn.pack(
            fill="x",
            padx=13,
            pady=2,
            ipady=4
        )

        return btn

    def make_attack_button(
        self,
        parent,
        text,
        attack_name,
        command,
        row,
        column
    ):

        button = tk.Button(
            parent,
            text=text,
            command=lambda: self.launch_attack_visual(
                attack_name,
                command
            ),
            bg="#3a1c23",
            fg=TEXT,
            activebackground="#5b202d",
            activeforeground="white",
            relief="flat",
            borderwidth=0,
            font=("Segoe UI", 8, "bold"),
            cursor="hand2",
            height=2
        )

        button.grid(
            row=row,
            column=column,
            sticky="ew",
            padx=2,
            pady=2
        )

        return button

    # ========================================================
    # ATTACK SELECTION / DETAILS
    # ========================================================

    def select_and_launch_attack(self, attack_name, attack_method):
        self.selected_attack = attack_name
        self.update_attack_panel()
        self.launch_attack_visual(attack_name, attack_method)

    def update_attack_detail_panel(self):
        if not hasattr(self, "attack_detail_panel"):
            return

        attack = self.selected_attack

        if not attack:
            self.attack_detail_panel.config(
                text=(
                    "ATTACK DETAILS\n"
                    "Select one of the four attacks above.\n"
                    "The dashboard will show the target, attack path,\n"
                    "defense mechanism, and final result."
                ),
                fg=SECONDARY
            )
            return

        result = self.attack_results.get(attack, "NOT RUN")
        target = self.get_attack_target(attack) or "WAITING"

        defense = {
            "Unauthorized Node": "Registration + certificate verification",
            "Replay Attack": "Nonce / replay protection",
            "Impersonation Attack": "Certificate <-> ECC public-key binding",
            "MITM Attack": "STS: ephemeral ECDH keys signed w/ certified key",
        }.get(attack, "SwarmAuth security controls")

        path = {
            "Unauthorized Node": "ATTACKER -> SWARM ENTRY -> CERT CHECK -> BLOCK",
            "Replay Attack": "CAPTURE -> REPLAY -> NONCE CHECK -> BLOCK",
            "Impersonation Attack": "FAKE UAV -> CLAIM ID -> KEY/CERT CHECK -> BLOCK",
            "MITM Attack": "INTERCEPT ECDH -> SUBSTITUTE KEY -> SIG CHECK -> BLOCK",
        }.get(attack, "ATTACK -> VERIFY -> BLOCK")

        marker = (
            "[OK]" if result == "DETECTED / BLOCKED"
            else "[XX]" if result == "FAILED"
            else "[--]"
        )

        self.attack_detail_panel.config(
            text=(
                f"ATTACK: {attack.upper()}\n"
                f"Target      : {target}\n"
                f"Attack Path : {path}\n"
                f"Protection  : {defense}\n"
                f"Result      : {marker} {result}\n"
                f"Visual      : RED = ATTACK / GREEN = BLOCKED"
            ),
            fg=(
                SUCCESS if result == "DETECTED / BLOCKED"
                else DANGER if result == "FAILED"
                else SECONDARY
            )
        )

    # ========================================================
    # LIVE ATTACK VISUALIZATION
    # ========================================================

    def attack_prerequisites_met(self, attack_name):

        leader_id = self.simulation.leader_id

        if leader_id is None:
            return False

        if attack_name == "Unauthorized Node":
            return True

        _, member, _ = self.resolve_attack_target()

        return member is not None

    def launch_attack_visual(
        self,
        attack_name,
        attack_method
    ):

        self.selected_attack = attack_name
        self.update_attack_detail_panel()

        if self.attack_visual_active:
            self.add_event(
                "[SECURITY] Finish the current attack visualization first.",
                "warning"
            )
            return

        if not self.attack_prerequisites_met(
            attack_name
        ):
            self.add_event(
                f"[ATTACK] {attack_name}: prerequisites not met.",
                "warning"
            )
            attack_method()
            return

        self.attack_visual_active = True
        self.attack_visual_name = attack_name
        self.attack_visual_step = 0

        self.canvas.delete("attack_visual")

        if attack_name == "Unauthorized Node":

            self.show_top_banner(
                "attack_banner",
                f"⚠ ATTACK IN PROGRESS — {attack_name.upper()}",
                "#7f1d1d",
                subtitle=(
                    "UNREGISTERED UAV ATTEMPTING TO JOIN "
                    "VIA THE BASE STATION"
                )
            )

        else:

            self.show_top_banner(
                "attack_banner",
                f"⚠ ATTACK IN PROGRESS — {attack_name.upper()}",
                "#7f1d1d"
            )

        self.add_event(
            f"[ATTACK] {attack_name} launched from Dashboard.",
            "attack"
        )

        self.add_event(
            "[ATTACK] Red path = hostile traffic / attacker.",
            "attack"
        )

        self.animate_attack_visual(
            attack_method
        )

    def get_attack_target(self, attack_name):

        leader_id = self.simulation.leader_id

        if attack_name == "Unauthorized Node":
            return leader_id

        _, member, _ = self.resolve_attack_target()

        if member is not None:
            return member.drone_id

        return leader_id

    def animate_attack_visual(
        self,
        attack_method
    ):

        if not self.attack_visual_active:
            return

        target_id = self.get_attack_target(
            self.attack_visual_name
        )

        target = (
            self.simulation.get_drone(
                target_id
            )
            if target_id
            else None
        )

        if target is None:
            self.finish_attack_visual(
                attack_method
            )
            return

        is_unauthorized = (
            self.attack_visual_name == "Unauthorized Node"
        )

        canvas_width = max(
            self.canvas.winfo_width(),
            900
        )

        # For the Unauthorized Node attack the rogue UAV is
        # not attacking the Leader over an existing secure
        # link - it is trying to walk in through the front
        # door of the Base Station and get itself registered.
        # It gets a different destination and a different
        # look, instead of reusing the generic MITM-style
        # "attacker box" animation used by the other three
        # attacks.
        if is_unauthorized:
            dest_x, dest_y = self.base_station_canvas_pos()
            dest_x += 0
            dest_y -= 60
        else:
            dest_x = target["x"]
            dest_y = target["y"]

        target_x = target["x"]
        target_y = target["y"]

        start_x = canvas_width - 90
        start_y = 85

        total_steps = 12
        step = self.attack_visual_step

        progress = min(
            step / total_steps,
            1.0
        )

        if self.attack_visual_name == "Replay Attack":
            offset_y = 80
        elif self.attack_visual_name == "Impersonation Attack":
            offset_y = -70
        elif self.attack_visual_name == "MITM Attack":
            offset_y = 20
        else:
            offset_y = 0

        attacker_x = (
            start_x
            + (dest_x - start_x) * progress
        )

        attacker_y = (
            start_y
            + (dest_y + offset_y - start_y)
            * progress
        )

        self.canvas.delete(
            "attack_visual"
        )

        # Hostile route.
        self.canvas.create_line(
            start_x,
            start_y,
            dest_x,
            dest_y,
            fill=ROGUE if is_unauthorized else DANGER,
            width=2,
            dash=(8, 5),
            tags="attack_visual"
        )

        if is_unauthorized:

            # -------------------------------------------
            # UNAUTHORIZED NODE: distinct rogue-UAV marker
            # (orange, dashed outline, "?" identity) flying
            # toward the Base Station registration gate -
            # not the leader/member "hacker box" used by
            # the other three attacks.
            # -------------------------------------------

            bx, by = self.base_station_canvas_pos()

            self.canvas.create_oval(
                bx - 60, by - 90,
                bx + 60, by + 10,
                outline=ROGUE,
                width=2,
                dash=(5, 3),
                tags="attack_visual"
            )

            self.canvas.create_oval(
                attacker_x - 15, attacker_y - 15,
                attacker_x + 15, attacker_y + 15,
                fill="#3a2410",
                outline=ROGUE,
                width=2,
                dash=(3, 2),
                tags="attack_visual"
            )

            for dx, dy in (
                (-15, -15), (15, -15), (-15, 15), (15, 15)
            ):
                self.canvas.create_line(
                    attacker_x, attacker_y,
                    attacker_x + dx, attacker_y + dy,
                    fill=ROGUE,
                    width=2,
                    tags="attack_visual"
                )

            self.canvas.create_text(
                attacker_x,
                attacker_y,
                text="?",
                fill=ROGUE,
                font=("Segoe UI", 11, "bold"),
                tags="attack_visual"
            )

            self.canvas.create_rectangle(
                attacker_x - 78,
                attacker_y - 46,
                attacker_x + 78,
                attacker_y - 22,
                fill="#2b1c0a",
                outline=ROGUE,
                tags="attack_visual"
            )

            self.canvas.create_text(
                attacker_x,
                attacker_y - 34,
                text="UNREGISTERED UAV-99",
                fill="#fed7aa",
                font=("Segoe UI", 8, "bold"),
                tags="attack_visual"
            )

            self.canvas.create_text(
                bx,
                by + 70,
                text="TARGET: BASE STATION (REGISTRATION GATE)",
                fill=ROGUE,
                font=("Consolas", 8, "bold"),
                tags="attack_visual"
            )

        else:

            # Target highlight.
            self.canvas.create_oval(
                target_x - 38,
                target_y - 38,
                target_x + 38,
                target_y + 38,
                outline=DANGER,
                width=2,
                dash=(5, 3),
                tags="attack_visual"
            )

            # Attacker drone marker.
            self.canvas.create_oval(
                attacker_x - 19,
                attacker_y - 19,
                attacker_x + 19,
                attacker_y + 19,
                fill="#7f1d1d",
                outline="#fecaca",
                width=2,
                tags="attack_visual"
            )

            self.canvas.create_line(
                attacker_x - 26,
                attacker_y,
                attacker_x + 26,
                attacker_y,
                fill=DANGER,
                width=5,
                tags="attack_visual"
            )

            self.canvas.create_line(
                attacker_x,
                attacker_y - 26,
                attacker_x,
                attacker_y + 26,
                fill=DANGER,
                width=5,
                tags="attack_visual"
            )

            self.canvas.create_oval(
                attacker_x - 6,
                attacker_y - 6,
                attacker_x + 6,
                attacker_y + 6,
                fill="#fee2e2",
                outline="",
                tags="attack_visual"
            )

            # Attack label.
            self.canvas.create_rectangle(
                attacker_x - 95,
                attacker_y - 58,
                attacker_x + 95,
                attacker_y - 32,
                fill="#2b1015",
                outline=DANGER,
                tags="attack_visual"
            )

            self.canvas.create_text(
                attacker_x,
                attacker_y - 45,
                text=self.attack_visual_name.upper(),
                fill="#fecaca",
                font=("Segoe UI", 8, "bold"),
                tags="attack_visual"
            )

            self.canvas.create_text(
                target_x,
                target_y + 94,
                text=f"TARGET: {target_id}",
                fill=DANGER,
                font=("Consolas", 8, "bold"),
                tags="attack_visual"
            )

        if step < total_steps:

            self.attack_visual_step += 1

            self.attack_visual_job = (
                self.root.after(
                    70,
                    lambda: self.animate_attack_visual(
                        attack_method
                    )
                )
            )

            return

        if is_unauthorized:

            # -------------------------------------------
            # Base-Station-specific rejection: a gate
            # stamp at the Base Station itself, distinct
            # from the green protection shield drawn
            # around a drone for the other three attacks.
            # -------------------------------------------

            bx, by = self.base_station_canvas_pos()

            self.canvas.create_rectangle(
                bx - 56, by - 88,
                bx + 56, by - 26,
                outline=SUCCESS,
                width=4,
                tags="attack_visual"
            )

            self.canvas.create_line(
                bx - 40, by - 76,
                bx + 40, by - 38,
                fill=SUCCESS,
                width=5,
                tags="attack_visual"
            )

            self.canvas.create_line(
                bx - 40, by - 38,
                bx + 40, by - 76,
                fill=SUCCESS,
                width=5,
                tags="attack_visual"
            )

            self.canvas.create_text(
                bx,
                by - 104,
                text="ACCESS DENIED — GATE CLOSED",
                fill=SUCCESS,
                font=("Segoe UI", 9, "bold"),
                tags="attack_visual"
            )

            self.canvas.create_text(
                bx,
                by + 70,
                text="NO CERTIFICATE ON FILE  →  REJECTED",
                fill=SUCCESS,
                font=("Segoe UI", 8, "bold"),
                tags="attack_visual"
            )

        else:

            # SwarmAuth protection shield.
            self.canvas.create_oval(
                target_x - 46,
                target_y - 46,
                target_x + 46,
                target_y + 46,
                outline=SUCCESS,
                width=5,
                tags="attack_visual"
            )

            self.canvas.create_text(
                target_x,
                target_y - 92,
                text="SWARMAUTH PROTECTION ACTIVE",
                fill=SUCCESS,
                font=("Segoe UI", 9, "bold"),
                tags="attack_visual"
            )

            self.canvas.create_text(
                target_x,
                target_y + 116,
                text="VERIFY  →  DETECT  →  BLOCK",
                fill=SUCCESS,
                font=("Segoe UI", 8, "bold"),
                tags="attack_visual"
            )

        self.add_event(
            "[SECURITY] Attack reached "
            + (
                "the Base Station gate."
                if is_unauthorized
                else "protected UAV."
            ),
            "warning"
        )

        self.add_event(
            "[SECURITY] SwarmAuth verification is now blocking it.",
            "success"
        )

        self.root.after(
            650,
            lambda: self.finish_attack_visual(
                attack_method
            )
        )

    def finish_attack_visual(
        self,
        attack_method
    ):

        if self.attack_visual_job is not None:

            try:
                self.root.after_cancel(
                    self.attack_visual_job
                )
            except Exception:
                pass

            self.attack_visual_job = None

        try:
            attack_method()
        finally:

            self.attack_visual_active = False

            self.root.after(
                900,
                lambda: self.canvas.delete(
                    "attack_visual"
                )
            )

    # ========================================================
    # EVENT LOG
    # ========================================================

    def build_event_log(self):

        frame = tk.Frame(
            self.root,
            bg=PANEL_DARK,
            height=150
        )

        frame.pack(
            fill="x",
            padx=14,
            pady=(0, 12)
        )

        frame.pack_propagate(False)

        tk.Label(
            frame,
            text="SECURITY EVENT LOG",
            bg=PANEL_DARK,
            fg=TEXT,
            font=("Segoe UI", 10, "bold")
        ).pack(
            anchor="w",
            padx=14,
            pady=5
        )

        self.event_log = tk.Text(
            frame,
            bg=CANVAS_BG,
            fg=SECONDARY,
            relief="flat",
            borderwidth=0,
            font=("Consolas", 8),
            height=5
        )

        self.event_log.pack(
            fill="both",
            expand=True,
            padx=9,
            pady=(0, 7)
        )

        self.event_log.tag_config(
            "info",
            foreground=SECONDARY
        )

        self.event_log.tag_config(
            "success",
            foreground=SUCCESS
        )

        self.event_log.tag_config(
            "warning",
            foreground=WARNING
        )

        self.event_log.tag_config(
            "attack",
            foreground=DANGER
        )

    def add_event(
        self,
        message,
        kind="info"
    ):

        self.events.append(
            (
                datetime.now().strftime(
                    "%Y-%m-%d %H:%M:%S"
                ),
                message,
                kind
            )
        )

        if len(self.events) > 150:
            self.events.pop(0)

        if hasattr(
            self,
            "event_log"
        ):

            self.event_log.insert(
                tk.END,
                message + "\n",
                kind
            )

            self.event_log.see(
                tk.END
            )

    # ========================================================
    # UAV ID
    # ========================================================

    def get_next_drone_id(self):

        while True:

            drone_id = (
                f"UAV-{self.next_drone_number:02d}"
            )

            self.next_drone_number += 1

            if drone_id not in self.security_drones:

                return drone_id

    # ========================================================
    # ADD LEADER
    # ========================================================

    def add_leader(self):

        if self.simulation.leader_id is not None:

            messagebox.showwarning(
                "Leader Exists",
                "The swarm already has a Leader UAV."
            )
            return

        if (
            self.simulation.drone_count()
            >= MAX_DRONES
        ):

            messagebox.showwarning(
                "Capacity",
                "Maximum swarm size is 10 UAVs."
            )
            return

        drone_id = self.get_next_drone_id()

        drone = Drone(
            drone_id=drone_id,
            role="leader"
        )

        try:

            self.base_station.register_drone(
                drone
            )

            self.security_drones[
                drone_id
            ] = drone

            success = (
                self.simulation.add_drone(
                    drone_id,
                    role="leader"
                )
            )

            if not success:

                raise RuntimeError(
                    "Swarm simulation rejected the Leader."
                )

        except Exception as error:

            self.security_drones.pop(
                drone_id,
                None
            )

            messagebox.showerror(
                "Leader Deployment Failed",
                str(error)
            )

            return

        self.selected_drone = drone_id

        self.add_event(
            f"[SWARM] {drone_id} deployed as LEADER.",
            "success"
        )

        self.add_event(
            f"[BS] {drone_id} registered with Base Station.",
            "info"
        )

        self.add_event(
            "[BS] ECC key pair and digital certificate provisioned.",
            "info"
        )

    # ========================================================
    # APPLY PROJECT ELECTION PARAMETERS
    # ========================================================

    def apply_election_parameters(self, drone):
        """
        Apply the exact Battery / Trust / Signal / CPU values
        defined by the SwarmAuth project.

        The LeaderElection class then calculates the weighted
        score from these live values.
        """

        parameters = self.election_parameters.get(
            drone.drone_id
        )

        if parameters is None:
            return False

        (
            battery,
            trust,
            signal,
            cpu
        ) = parameters

        drone.battery = battery
        drone.trust_score = trust
        drone.signal_quality = signal
        drone.cpu_capability = cpu

        return True

    # ========================================================
    # LEADER ELECTION CANDIDATE DISPLAY
    # ========================================================

    def display_election_candidates(
        self,
        election,
        members
    ):
        """
        Show every eligible candidate and its real weighted
        election score in the dashboard event log.
        """

        self.add_event(
            "[ELECTION] Candidate evaluation started.",
            "info"
        )

        self.add_event(
            "[ELECTION] Weights: "
            "Battery 30% | Trust 30% | "
            "Signal 20% | CPU 20%.",
            "info"
        )

        for candidate in members:
            score = election.calculate_score(candidate)

            self.add_event(
                f"[CANDIDATE] {candidate.drone_id} | "
                f"Battery={candidate.battery:.2f} | "
                f"Trust={candidate.trust_score:.2f} | "
                f"Signal={candidate.signal_quality:.2f} | "
                f"CPU={candidate.cpu_capability:.2f} | "
                f"Score={score:.2f}",
                "info"
            )

    # ========================================================
    # ADD MEMBER
    # ========================================================

    def add_member(self):

        if self.simulation.leader_id is None:

            messagebox.showwarning(
                "Leader Required",
                "Deploy the Leader before adding Members."
            )
            return

        if (
            self.simulation.drone_count()
            >= MAX_DRONES
        ):

            messagebox.showwarning(
                "Capacity",
                "Maximum swarm size is 10 UAVs."
            )
            return

        if self.auth_in_progress:

            messagebox.showwarning(
                "Authentication Busy",
                "Wait until the current authentication "
                "operation finishes."
            )
            return

        drone_id = self.get_next_drone_id()

        drone = Drone(
            drone_id=drone_id,
            role="member"
        )

        # IMPORTANT:
        # Do not let every Drone keep the model defaults of
        # 100/100/100/100. The project defines individual
        # election factors for every Member.
        if not self.apply_election_parameters(drone):
            messagebox.showerror(
                "Member Deployment Failed",
                f"No project election parameters exist for {drone_id}."
            )
            return

        self.add_event(
            f"[ELECTION] {drone_id} parameters loaded: "
            f"Battery={drone.battery:.0f} | "
            f"Trust={drone.trust_score:.0f} | "
            f"Signal={drone.signal_quality:.0f} | "
            f"CPU={drone.cpu_capability:.0f}.",
            "info"
        )

        try:

            self.base_station.register_drone(
                drone
            )

            self.security_drones[
                drone_id
            ] = drone

            success = (
                self.simulation.add_drone(
                    drone_id,
                    role="member"
                )
            )

            if not success:

                raise RuntimeError(
                    "Swarm simulation rejected the Member."
                )

        except Exception as error:

            self.security_drones.pop(
                drone_id,
                None
            )

            messagebox.showerror(
                "Member Deployment Failed",
                str(error)
            )

            return

        self.selected_drone = drone_id

        self.add_event(
            f"[SWARM] {drone_id} joined as MEMBER.",
            "info"
        )

        self.add_event(
            f"[BS] {drone_id} registered and provisioned.",
            "info"
        )

        self.add_event(
            f"[AUTH] Starting authentication for {drone_id}.",
            "info"
        )

        self.update_selected_drone()

        self.root.after(
            250,
            lambda: self.authenticate_member(
                drone_id
            )
        )

    # ========================================================
    # REMOVE MEMBER
    # ========================================================

    def remove_selected(self):

        if self.selected_drone is None:

            messagebox.showwarning(
                "Remove UAV",
                "Select a Member UAV first."
            )
            return

        drone_id = self.selected_drone

        if drone_id == self.simulation.leader_id:

            messagebox.showwarning(
                "Leader",
                "Use one of the 'Simulate Scenario' "
                "buttons for the current Leader."
            )
            return

        try:

            removed = (
                self.simulation.remove_drone(
                    drone_id
                )
            )

        except Exception as error:

            messagebox.showerror(
                "Remove UAV",
                str(error)
            )
            return

        if removed:

            self.security_drones.pop(
                drone_id,
                None
            )

            self.selected_drone = None

            self.add_event(
                f"[SWARM] {drone_id} removed from swarm.",
                "warning"
            )

            self.recompute_deputy_leader()

    # ========================================================
    # RESET
    # ========================================================

    def reset_swarm(self):

        self.create_security_engine()

        self.selected_drone = None
        self.next_drone_number = 1
        self.auth_in_progress = False

        self.events.clear()
        self.authentication_latency.clear()
        self.election_history.clear()
        self.withdrawn_leaders.clear()

        # Restore the project's fixed election-factor table.
        self.election_parameters = {
            "UAV-02": (82, 96, 88, 90),
            "UAV-03": (91, 89, 94, 85),
            "UAV-04": (76, 98, 91, 95),
            "UAV-05": (88, 92, 87, 88),
            "UAV-06": (95, 85, 90, 82),
            "UAV-07": (79, 94, 96, 91),
            "UAV-08": (87, 90, 89, 97),
            "UAV-09": (93, 87, 92, 86),
            "UAV-10": (84, 95, 93, 89),
        }

        self.attack_results = {
            "Unauthorized Node": "NOT RUN",
            "Replay Attack": "NOT RUN",
            "Impersonation Attack": "NOT RUN",
            "MITM Attack": "NOT RUN",
        }

        self.attack_visual_active = False
        self.attack_visual_name = None
        self.attack_visual_step = 0
        self.selected_attack = None
        self.attack_sequence_running = False

        if hasattr(self, "canvas"):
            self.canvas.delete("attack_visual")

        self.auth_state = (
            self.default_auth_state()
        )

        if hasattr(
            self,
            "event_log"
        ):

            self.event_log.delete(
                "1.0",
                tk.END
            )

        self.update_auth_panel()
        self.update_attack_panel()
        self.update_deputy_panel()

        self.add_event(
            "[SYSTEM] Swarm reset.",
            "info"
        )

        self.add_event(
            "[SYSTEM] Security protocols reset.",
            "info"
        )

    # ========================================================
    # AUTHENTICATION
    # ========================================================

    def authenticate_selected(self):

        if self.selected_drone is None:

            messagebox.showwarning(
                "Authentication",
                "Select a Member UAV first."
            )
            return

        if (
            self.selected_drone
            == self.simulation.leader_id
        ):

            messagebox.showwarning(
                "Authentication",
                "The Leader cannot authenticate itself."
            )
            return

        self.authenticate_member(
            self.selected_drone
        )

    def authenticate_member(
        self,
        drone_id
    ):

        if self.auth_in_progress:
            return

        member = self.security_drones.get(
            drone_id
        )

        leader_id = (
            self.simulation.leader_id
        )

        leader = self.security_drones.get(
            leader_id
        )

        if member is None or leader is None:

            self.add_event(
                "[AUTH] Authentication aborted: "
                "UAV security identity not found.",
                "attack"
            )

            return

        self.auth_in_progress = True
        self.selected_drone = drone_id

        self.auth_state = (
            self.default_auth_state()
        )

        self.auth_state["member"] = (
            member.drone_id
        )

        self.auth_state["leader"] = (
            leader.drone_id
        )

        self.auth_state["certificate"] = (
            "VERIFYING"
        )

        self.auth_state["mutual"] = (
            "IN PROGRESS"
        )

        self.update_auth_panel()

        self.add_event(
            f"[AUTH] {member.drone_id} -> "
            f"{leader.drone_id}: Join Request + Certificate",
            "info"
        )

        start = time.perf_counter()

        try:

            certificate_valid = (
                self.authentication.verify_certificate(
                    member
                )
            )

        except Exception as error:

            certificate_valid = False

            self.add_event(
                f"[AUTH] Certificate verification error: "
                f"{error}",
                "attack"
            )

        certificate_latency = (
            time.perf_counter()
            - start
        ) * 1000

        self.authentication_latency[
            member.drone_id
        ] = certificate_latency

        if not certificate_valid:

            member.authorized = False

            self.auth_state[
                "certificate"
            ] = "REJECTED"

            self.auth_state[
                "mutual"
            ] = "FAILED"

            self.auth_state[
                "session"
            ] = "BLOCKED"

            try:

                self.simulation.set_authenticated(
                    member.drone_id,
                    False
                )

            except Exception:
                pass

            self.update_auth_panel()

            self.add_event(
                f"[AUTH] {member.drone_id}: "
                "Certificate verification FAILED.",
                "attack"
            )

            self.add_event(
                f"[TIME] Certificate verification: "
                f"{certificate_latency:.4f} ms.",
                "info"
            )

            self.auth_in_progress = False

            return

        self.auth_state[
            "certificate"
        ] = "VERIFIED"

        self.update_auth_panel()

        self.add_event(
            f"[AUTH] {member.drone_id}: "
            "Certificate VERIFIED.",
            "success"
        )

        self.add_event(
            f"[AUTH] Certificate latency: "
            f"{certificate_latency:.4f} ms.",
            "info"
        )

        self.root.after(
            550,
            lambda: self.execute_mutual_authentication(
                leader,
                member,
                start
            )
        )

    def execute_mutual_authentication(
        self,
        leader,
        member,
        start
    ):

        self.auth_state[
            "challenge"
        ] = "NONCE CHALLENGE"

        self.update_auth_panel()

        self.add_event(
            f"[AUTH] {leader.drone_id} -> "
            f"{member.drone_id}: Nonce Challenge",
            "info"
        )

        self.root.after(
            500,
            lambda: self.execute_signed_response(
                leader,
                member,
                start
            )
        )

    def execute_signed_response(
        self,
        leader,
        member,
        start
    ):

        self.auth_state[
            "challenge"
        ] = "SENT"

        self.auth_state[
            "response"
        ] = "SIGNED RESPONSE"

        self.auth_state[
            "signature"
        ] = "VERIFYING"

        self.update_auth_panel()

        self.add_event(
            f"[AUTH] {member.drone_id} -> "
            f"{leader.drone_id}: Signed Challenge Response",
            "info"
        )

        self.root.after(
            450,
            lambda: self.execute_real_mutual_auth(
                leader,
                member,
                start
            )
        )

    def execute_real_mutual_auth(
        self,
        leader,
        member,
        start
    ):

        try:

            # Exact project implementation.
            result = (
                self.authentication.mutual_authentication(
                    leader,
                    member
                )
            )

        except Exception as error:

            result = False

            self.add_event(
                f"[AUTH] Mutual authentication error: "
                f"{error}",
                "attack"
            )

        elapsed = (
            time.perf_counter()
            - start
        ) * 1000

        self.auth_state[
            "latency"
        ] = elapsed

        if not result:

            member.authorized = False

            self.auth_state[
                "response"
            ] = "REJECTED"

            self.auth_state[
                "signature"
            ] = "FAILED"

            self.auth_state[
                "mutual"
            ] = "FAILED"

            self.auth_state[
                "session"
            ] = "BLOCKED"

            try:

                self.simulation.set_authenticated(
                    member.drone_id,
                    False
                )

            except Exception:
                pass

            self.update_auth_panel()

            self.add_event(
                f"[AUTH] Mutual Authentication FAILED: "
                f"{member.drone_id}.",
                "attack"
            )

            self.add_event(
                f"[TIME] Authentication latency: "
                f"{elapsed:.4f} ms.",
                "info"
            )

            self.auth_in_progress = False

            return

        member.authorized = True

        self.auth_state[
            "response"
        ] = "VERIFIED"

        self.auth_state[
            "signature"
        ] = "VERIFIED"

        self.auth_state[
            "mutual"
        ] = "SUCCESS"

        try:

            self.simulation.set_authenticated(
                member.drone_id,
                True
            )

        except Exception:
            pass

        self.update_auth_panel()

        self.add_event(
            f"[AUTH] Mutual Authentication SUCCESS: "
            f"{member.drone_id}.",
            "success"
        )

        self.add_event(
            f"[TIME] Total authentication latency: "
            f"{elapsed:.4f} ms.",
            "success"
        )

        self.root.after(
            500,
            lambda: self.establish_session(
                leader,
                member
            )
        )

    # ========================================================
    # ECDH
    # ========================================================

    def establish_session(
        self,
        leader,
        member
    ):

        self.auth_state[
            "session"
        ] = "ESTABLISHING"

        self.update_auth_panel()

        self.add_event(
            f"[KEY] ECDH session establishment: "
            f"{leader.drone_id} <-> {member.drone_id}",
            "info"
        )

        try:

            result = (
                self.key_exchange.establish_session(
                    leader,
                    member
                )
            )

        except Exception as error:

            result = False

            self.add_event(
                f"[KEY] ECDH error: {error}",
                "attack"
            )

        if not result:

            self.auth_state[
                "session"
            ] = "FAILED"

            self.update_auth_panel()

            self.add_event(
                f"[KEY] ECDH session FAILED for "
                f"{member.drone_id}.",
                "attack"
            )

            self.auth_in_progress = False

            return

        self.auth_state[
            "session"
        ] = "ESTABLISHED"

        self.update_auth_panel()

        self.add_event(
            f"[KEY] ECDH session ESTABLISHED: "
            f"{leader.drone_id} <-> {member.drone_id}.",
            "success"
        )

        self.add_event(
            f"[SECURE] {member.drone_id} is ready for "
            "AES-GCM communication.",
            "success"
        )

        self.auth_in_progress = False

        # SCENARIO 2: keep the standby Deputy Leader current
        # now that the swarm membership / authentication
        # state has changed.
        self.recompute_deputy_leader()

    # ========================================================
    # SCENARIO 2 - DEPUTY / BACKUP LEADER (STANDBY)
    # ========================================================

    def recompute_deputy_leader(self):
        """
        Continuously (not at failure time) pre-computes the
        standby Deputy Leader: the highest weighted-score
        AUTHENTICATED, ONLINE Member. This is what allows
        handle_leader_failure() to perform an instant handoff
        instead of recomputing everything after the Leader
        has already failed.
        """

        leader_id = self.simulation.leader_id

        if leader_id is None:
            self.deputy_leader_id = None
            self.update_deputy_panel()
            return

        election = LeaderElection()

        eligible_members = [
            drone
            for drone_id, drone in self.security_drones.items()
            if (
                drone_id != leader_id
                and drone.online
                and drone.authorized
            )
        ]

        current_leader = self.security_drones.get(leader_id)

        if current_leader is None or not eligible_members:
            self.deputy_leader_id = None
            self.update_deputy_panel()
            return

        deputy = election.designate_deputy(
            current_leader,
            eligible_members
        )

        new_deputy_id = deputy.drone_id if deputy else None

        if new_deputy_id != self.deputy_leader_id:

            self.deputy_leader_id = new_deputy_id

            if new_deputy_id is not None:

                score = election.calculate_score(deputy)

                self.add_event(
                    f"[DEPUTY] Standby Deputy Leader updated: "
                    f"{new_deputy_id} (score={score:.2f}).",
                    "info"
                )

        self.update_deputy_panel()

    def update_deputy_panel(self):

        if not hasattr(self, "deputy_panel"):
            return

        deputy_text = self.deputy_leader_id or "NONE"

        mode_text = self.last_recovery_mode or "N/A"

        self.deputy_panel.config(
            text=(
                "SCENARIO 2 - DEPUTY LEADER\n"
                f"Deputy (standby): {deputy_text}\n"
                f"Last recovery mode: {mode_text}"
            )
        )

    # ========================================================
    # AUTH DISPLAY
    # ========================================================

    def status(self, value):

        if value in (
            "VERIFIED",
            "SUCCESS",
            "ESTABLISHED"
        ):
            return f"[OK] {value}"

        if value in (
            "VERIFYING",
            "SENT",
            "NONCE CHALLENGE",
            "SIGNED RESPONSE",
            "VERIFYING",
            "IN PROGRESS",
            "ESTABLISHING"
        ):
            return f"[..] {value}"

        if value in (
            "FAILED",
            "REJECTED",
            "BLOCKED"
        ):
            return f"[XX] {value}"

        return f"[--] {value}"

    def update_auth_panel(self):

        if not hasattr(
            self,
            "auth_panel"
        ):
            return

        state = self.auth_state

        text = (
            f"Leader  : {state['leader']}\n"
            f"Member  : {state['member']}\n\n"
            f"1. Certificate : "
            f"{self.status(state['certificate'])}\n"
            f"2. Challenge   : "
            f"{self.status(state['challenge'])}\n"
            f"3. Response    : "
            f"{self.status(state['response'])}\n"
            f"4. Signature   : "
            f"{self.status(state['signature'])}\n"
            f"5. Mutual Auth : "
            f"{self.status(state['mutual'])}\n"
            f"6. ECDH Session: "
            f"{self.status(state['session'])}\n\n"
            f"Latency : {state['latency']:.4f} ms"
        )

        self.auth_panel.config(
            text=text
        )

    # ========================================================
    # BROADCAST MISSION
    # ========================================================

    def broadcast_mission(self):

        leader, member = self.get_authenticated_pair()

        if leader is None:
            messagebox.showwarning(
                "Mission Control",
                "Deploy a Leader first."
            )
            return

        authenticated_members = [
            drone_id
            for drone_id, drone in self.security_drones.items()
            if drone_id != leader.drone_id
            and drone.online
            and drone.authorized
        ]

        if not authenticated_members:
            messagebox.showwarning(
                "Mission Control",
                "Authenticate at least one Member UAV first."
            )
            return

        self.add_event(
            f"[MISSION] {leader.drone_id}: BROADCAST "
            f"MISSION COMMAND to {len(authenticated_members)} "
            f"authenticated UAV(s).",
            "info"
        )

        for drone_id in authenticated_members:

            self.add_event(
                f"[MISSION] {leader.drone_id} -> {drone_id}: "
                "MOVE TO FORMATION POINT.",
                "success"
            )

        self.add_event(
            "[MISSION] Broadcast completed through "
            "authenticated swarm links.",
            "success"
        )

    # ========================================================
    # SECURE MESSAGE
    # ========================================================

    def get_authenticated_pair(self):

        leader_id = (
            self.simulation.leader_id
        )

        leader = self.security_drones.get(
            leader_id
        )

        if leader is None:
            return None, None

        for drone_id, drone in (
            self.security_drones.items()
        ):

            if (
                drone_id != leader_id
                and drone.authorized
                and drone.online
            ):

                return leader, drone

        return leader, None

    # ========================================================
    # ATTACK TARGET SELECTION
    #
    # Attacks target whichever UAV the user has clicked/
    # selected in the swarm view (self.selected_drone), as
    # long as it is a valid candidate (registered, online,
    # authorized, and not the Leader itself). If nothing
    # valid is selected, this falls back to the previous
    # "first available Member" behavior so the buttons still
    # work without a manual selection.
    #
    # resolve_attack_target() is the pure lookup (no logging,
    # safe to call every animation frame). get_attack_pair()
    # wraps it and logs once, for the moment the real attack
    # actually executes.
    # ========================================================

    def resolve_attack_target(self):

        leader_id = (
            self.simulation.leader_id
        )

        leader = self.security_drones.get(
            leader_id
        )

        if leader is None:
            return None, None, False

        selected_id = self.selected_drone

        if selected_id is not None:

            candidate = self.security_drones.get(
                selected_id
            )

            if (
                candidate is not None
                and selected_id != leader_id
                and candidate.authorized
                and candidate.online
            ):

                return leader, candidate, True

        _, member = self.get_authenticated_pair()

        return leader, member, False

    def get_attack_pair(self):

        leader, member, was_manual = (
            self.resolve_attack_target()
        )

        if member is None:
            return leader, None

        if was_manual:

            self.add_event(
                f"[ATTACK] Target UAV: {member.drone_id} "
                "(manually selected).",
                "info"
            )

        else:

            self.add_event(
                f"[ATTACK] Target UAV: {member.drone_id} "
                "(auto-selected - no valid UAV was chosen "
                "manually).",
                "info"
            )

        return leader, member

    def send_secure_message(self):

        leader, member = (
            self.get_authenticated_pair()
        )

        if leader is None or member is None:

            messagebox.showwarning(
                "Secure Communication",
                "Authenticate at least one Member UAV first."
            )
            return

        message = (
            f"Mission command for "
            f"{member.drone_id}: HOLD POSITION"
        )

        self.add_event(
            f"[COMM] {leader.drone_id} -> "
            f"{member.drone_id}: Secure mission message.",
            "info"
        )

        start = time.perf_counter()

        try:

            result = (
                self.secure_communication.send_message(
                    leader,
                    member,
                    message
                )
            )

        except Exception as error:

            result = False

            self.add_event(
                f"[COMM] Secure communication error: "
                f"{error}",
                "attack"
            )

        elapsed = (
            time.perf_counter()
            - start
        ) * 1000

        if result:

            self.add_event(
                f"[COMM] AES-GCM secure communication "
                f"SUCCESS ({elapsed:.4f} ms).",
                "success"
            )

        else:

            self.add_event(
                "[COMM] Secure communication FAILED.",
                "attack"
            )

    # ========================================================
    # ATTACK UTILITIES
    # ========================================================

    # ========================================================
    # SCENARIO: AUTH PROTECTION ON / OFF
    #
    # This is a deliberate, clearly-labeled contrast demo:
    # "what does the SAME attack achieve if authentication
    # never happened in the first place?" It does NOT modify
    # or weaken the real AuthenticationProtocol / secure
    # channel classes used everywhere else in the project —
    # those stay fully intact and are what run whenever this
    # switch is ON (the default). When it's OFF, the attack
    # buttons instead walk through, in the Event Log, exactly
    # which specific guarantee (certificate binding, nonce
    # tracking, signed key exchange) is simply ABSENT without
    # authentication, and why that lets the attack through.
    # ========================================================

    def toggle_auth_protection(self):

        self.auth_protection_enabled = (
            not self.auth_protection_enabled
        )

        if self.auth_protection_enabled:

            self.auth_switch.config(
                text="●  AUTHENTICATION ON",
                fg=SUCCESS
            )

            self.add_event(
                "[SCENARIO] Authentication protection "
                "switched ON. Attacks now run against the "
                "real SwarmAuth protocol.",
                "success"
            )

        else:

            self.auth_switch.config(
                text="●  AUTHENTICATION OFF (DEMO)",
                fg=DANGER
            )

            self.add_event(
                "[SCENARIO] Authentication protection "
                "switched OFF for demonstration. Any attack "
                "run now shows what happens with NO "
                "certificate check, NO nonce tracking, and "
                "NO signed key exchange in place.",
                "attack"
            )

        self.update_attack_panel()

    def run_no_auth_attack_demo(
        self,
        attack_name,
        leader,
        member=None
    ):
        """
        Walks through, for one specific attack type, what
        succeeds when there is no authentication protecting
        the swarm. Called instead of the real test class
        whenever self.auth_protection_enabled is False.
        """

        target_id = (
            member.drone_id
            if member is not None
            else "the swarm"
        )

        explanations = {
            "Unauthorized Node": (
                "[NO-AUTH] There is no certificate to check "
                "and no registration step to fail. The Base "
                "Station has no way to tell a real UAV from "
                "an impostor, so the unregistered node is "
                "simply accepted as if it belonged to the "
                "swarm."
            ),
            "Replay Attack": (
                f"[NO-AUTH] {target_id} never established a "
                "session key or nonce counter, so there is "
                "nothing to check a captured command against. "
                "The attacker's replayed packet is executed "
                "again exactly like the first time."
            ),
            "Impersonation Attack": (
                f"[NO-AUTH] Without certificate-bound "
                f"identity, {target_id} has no way to verify "
                "who it is really talking to. The attacker "
                "simply claims to be a trusted UAV and is "
                "believed."
            ),
            "MITM Attack": (
                f"[NO-AUTH] The key exchange with {target_id} "
                "is never signed, so nothing stops an "
                "attacker sitting in the middle from handing "
                "each side its own key. Both sides think "
                "they're talking directly to each other while "
                "the attacker reads and can alter everything."
            ),
        }

        self.add_event(
            f"[SCENARIO] Running {attack_name} with "
            "authentication OFF.",
            "attack"
        )

        self.add_event(
            explanations.get(
                attack_name,
                "[NO-AUTH] No authentication means none of "
                "SwarmAuth's protections exist for this "
                "exchange."
            ),
            "attack"
        )

        self.set_attack_result(
            attack_name,
            False,
            reason="NO AUTH"
        )

        self.add_event(
            f"[SECURITY] {attack_name} SUCCEEDED against "
            f"{target_id} - authentication was OFF, so none "
            "of SwarmAuth's protections were in place.",
            "attack"
        )

    def set_attack_result(
        self,
        name,
        detected,
        reason=None
    ):

        if detected:

            result_text = "DETECTED / BLOCKED"

        elif reason:

            result_text = f"FAILED ({reason})"

        else:

            result_text = "FAILED"

        self.attack_results[
            name
        ] = result_text

        self.update_attack_panel()

        if detected:

            self.show_top_banner(
                "attack_banner",
                f"✔ BLOCKED BY SWARMAUTH — {name.upper()}",
                "#052e16",
                text_color=SUCCESS
            )

        else:

            banner_text = (
                f"✖ SECURITY FAILURE — {name.upper()}"
            )

            if reason:

                banner_text += f" ({reason})"

            self.show_top_banner(
                "attack_banner",
                banner_text,
                "#450a0a",
                text_color="#fecaca"
            )

        self.root.after(
            2200,
            lambda: self.clear_top_banner("attack_banner")
        )

    def update_attack_panel(self):

        if not hasattr(self, "attack_panel"):
            return

        lines = [
            "LIVE ATTACK STATUS — 4 ATTACKS",
            "--------------------------------",
        ]

        attack_numbers = {
            "Unauthorized Node": "01",
            "Replay Attack": "02",
            "Impersonation Attack": "03",
            "MITM Attack": "04",
        }

        for name, result in self.attack_results.items():
            if result == "DETECTED / BLOCKED":
                marker = "[OK]"
            elif result.startswith("FAILED"):
                marker = "[XX]"
            else:
                marker = "[--]"

            lines.append(f"{marker} [{attack_numbers[name]}] {name}: {result}")

        blocked = sum(
            1
            for result in self.attack_results.values()
            if result == "DETECTED / BLOCKED"
        )

        lines.append("")
        lines.append(f"PROTECTED: {blocked}/4 ATTACKS")
        lines.append(
            "Certificate | Nonce | Challenge-Response | AES-GCM"
        )

        self.attack_panel.config(text="\n".join(lines))
        self.update_attack_detail_panel()

    # ========================================================
    # ATTACK 1 - UNAUTHORIZED NODE
    # ========================================================

    def run_unauthorized_attack(self):

        self.selected_attack = "Unauthorized Node"
        self.update_attack_panel()

        leader = self.security_drones.get(
            self.simulation.leader_id
        )

        if leader is None:

            messagebox.showwarning(
                "Unauthorized Node",
                "Deploy a Leader first."
            )
            return

        if not self.auth_protection_enabled:

            self.run_no_auth_attack_demo(
                "Unauthorized Node",
                leader
            )
            return

        self.add_event(
            "[ATTACK] Unauthorized Node Injection started.",
            "attack"
        )

        try:

            test = UnauthorizedDroneTest(
                self.base_station,
                self.authentication
            )

            detected = bool(
                test.run_test(
                    leader
                )
            )

        except Exception as error:

            detected = False

            self.add_event(
                f"[ATTACK] Unauthorized test error: "
                f"{error}",
                "attack"
            )

        self.set_attack_result(
            "Unauthorized Node",
            detected
        )

        if detected:

            self.add_event(
                "[SECURITY] Unauthorized UAV rejected "
                "because it is not registered / certified.",
                "success"
            )

        else:

            self.add_event(
                "[SECURITY] Unauthorized UAV was accepted. "
                "SECURITY FAILURE.",
                "attack"
            )

    # ========================================================
    # ATTACK 2 - REPLAY
    # ========================================================

    def run_replay_attack(self):

        self.selected_attack = "Replay Attack"
        self.update_attack_panel()

        leader, member = (
            self.get_attack_pair()
        )

        if leader is None or member is None:

            messagebox.showwarning(
                "Replay Attack",
                "Authenticate at least one Member UAV first."
            )
            return

        if not self.auth_protection_enabled:

            self.run_no_auth_attack_demo(
                "Replay Attack",
                leader,
                member
            )
            return

        self.add_event(
            f"[ATTACK] Replay Attack started against "
            f"{member.drone_id}.",
            "attack"
        )

        try:

            test = ReplayAttackTest(
                self.secure_communication
            )

            detected = bool(
                test.run_test(
                    leader,
                    member
                )
            )

        except Exception as error:

            detected = False

            self.add_event(
                f"[ATTACK] Replay test error: "
                f"{error}",
                "attack"
            )

        self.set_attack_result(
            "Replay Attack",
            detected
        )

        if detected:

            self.add_event(
                "[SECURITY] Replayed nonce detected. "
                "Captured packet BLOCKED.",
                "success"
            )

        else:

            self.add_event(
                "[SECURITY] Replay packet was accepted. "
                "SECURITY FAILURE.",
                "attack"
            )

    # ========================================================
    # ATTACK 3 - IMPERSONATION
    # ========================================================

    def run_impersonation_attack(self):

        self.selected_attack = "Impersonation Attack"
        self.update_attack_panel()

        leader, member = (
            self.get_attack_pair()
        )

        if leader is None or member is None:

            messagebox.showwarning(
                "Impersonation Attack",
                "Authenticate at least one Member UAV first."
            )
            return

        if not self.auth_protection_enabled:

            self.run_no_auth_attack_demo(
                "Impersonation Attack",
                leader,
                member
            )
            return

        self.add_event(
            "[ATTACK] Impersonation Attack started.",
            "attack"
        )

        detected = False

        try:

            # ------------------------------------------------
            # Create attacker.
            # The attacker claims the legitimate member ID.
            # ------------------------------------------------

            attacker = Drone(
                drone_id=member.drone_id,
                role="member"
            )

            # Copy only the victim certificate.
            attacker.certificate = (
                member.certificate
            )

            # Generate a NEW private/public ECC key pair.
            attacker.private_key = (
                ec.generate_private_key(
                    ec.SECP256R1()
                )
            )

            attacker.public_key = (
                attacker.private_key.public_key()
            )

            self.add_event(
                f"[ATTACK] Attacker claims identity "
                f"{member.drone_id}.",
                "attack"
            )

            self.add_event(
                "[ATTACK] Victim certificate copied.",
                "attack"
            )

            self.add_event(
                "[ATTACK] Attacker has a different ECC key pair.",
                "attack"
            )

            # ------------------------------------------------
            # Real certificate verification.
            # Current project authentication checks that the
            # certificate public key matches drone.public_key.
            # ------------------------------------------------

            certificate_valid = (
                self.authentication.verify_certificate(
                    attacker
                )
            )

            detected = not certificate_valid

        except Exception as error:

            detected = False

            self.add_event(
                f"[ATTACK] Impersonation test error: "
                f"{error}",
                "attack"
            )

        self.set_attack_result(
            "Impersonation Attack",
            detected
        )

        if detected:

            self.add_event(
                "[SECURITY] Impersonator rejected: "
                "certificate/public-key binding failed.",
                "success"
            )

        else:

            self.add_event(
                "[SECURITY] Impersonator accepted. "
                "SECURITY FAILURE.",
                "attack"
            )

    # ========================================================
    # ATTACK 4 - MITM
    # ========================================================

    def run_mitm_attack(self):

        self.selected_attack = "MITM Attack"
        self.update_attack_panel()

        leader, member = (
            self.get_attack_pair()
        )

        if leader is None or member is None:

            messagebox.showwarning(
                "MITM Attack",
                "Authenticate at least one Member UAV first."
            )
            return

        if not self.auth_protection_enabled:

            self.run_no_auth_attack_demo(
                "MITM Attack",
                leader,
                member
            )
            return

        self.add_event(
            "[ATTACK] Man-in-the-Middle Attack started "
            "against the ECDH key-exchange phase.",
            "attack"
        )

        self.add_event(
            f"[ATTACK] Attacker positions itself between "
            f"{leader.drone_id} and {member.drone_id}.",
            "attack"
        )

        detected = False

        try:

            test = MITMAttackTest(
                self.key_exchange
            )

            detected = bool(
                test.run_test(
                    leader,
                    member
                )
            )

        except Exception as error:

            detected = False

            self.add_event(
                f"[ATTACK] MITM test error: {error}",
                "attack"
            )

        self.set_attack_result(
            "MITM Attack",
            detected
        )

        if detected:

            self.add_event(
                "[ATTACK] Attacker substituted its own "
                "ephemeral ECDH public key on both links.",
                "attack"
            )

            self.add_event(
                "[SECURITY] MITM detected / blocked: the "
                "substituted ephemeral key has no valid "
                "signature from the certified long-term key "
                "(STS).",
                "success"
            )

        else:

            self.add_event(
                "[ATTACK] Attacker substituted its own "
                "ephemeral ECDH public key on both links.",
                "attack"
            )

            self.add_event(
                "[SECURITY] Attacker derived a separate "
                "session key with each side. SECURITY FAILURE.",
                "attack"
            )

    # ========================================================
    # ALL FOUR ATTACKS
    # ========================================================

    def run_all_attacks(self):

        if self.attack_sequence_running or self.attack_visual_active:
            self.add_event(
                "[SECURITY] An attack sequence is already running.",
                "warning"
            )
            return

        if self.simulation.leader_id is None:
            messagebox.showwarning(
                "Security Testing",
                "Deploy a Leader first."
            )
            return

        _, member = self.get_authenticated_pair()

        if member is None:
            messagebox.showwarning(
                "Security Testing",
                "Authenticate at least one Member UAV first."
            )
            return

        self.attack_sequence_running = True

        self.add_event(
            "[PHASE 3] Starting complete four-attack security evaluation.",
            "warning"
        )

        sequence = [
            ("Unauthorized Node", self.run_unauthorized_attack),
            ("Replay Attack", self.run_replay_attack),
            ("Impersonation Attack", self.run_impersonation_attack),
            ("MITM Attack", self.run_mitm_attack),
        ]

        def run_next(index=0):

            if index >= len(sequence):
                self.attack_sequence_running = False

                blocked = sum(
                    1
                    for result in self.attack_results.values()
                    if result == "DETECTED / BLOCKED"
                )

                self.add_event(
                    f"[PHASE 3] Security evaluation complete: "
                    f"{blocked}/4 attacks detected and blocked.",
                    "success" if blocked == 4 else "warning"
                )

                self.update_attack_panel()
                return

            attack_name, method = sequence[index]
            self.selected_attack = attack_name
            self.update_attack_panel()

            self.launch_attack_visual(
                attack_name,
                lambda: self._run_attack_and_continue(
                    method,
                    lambda: run_next(index + 1)
                )
            )

        run_next()

    def _run_attack_and_continue(self, method, next_step):

        method()

        self.root.after(
            650,
            next_step
        )

    # ========================================================
    # LEADER FAILURE / RE-ELECTION
    # ========================================================

    def show_recovery_visual(
        self,
        recovery_mode,
        old_id,
        old_pos,
        new_id=None,
        new_pos=None
    ):

        # Makes the two recovery scenarios (Scenario 2 -
        # Instant Handoff, Scenario 1 - Full Election, and
        # the Safe Mode fallback) visible directly on the
        # canvas, at the moment they happen - not only in
        # the side panel / event log.

        self.canvas.delete("recovery_visual")

        if recovery_mode == "INSTANT_HANDOFF":

            band_color = SUCCESS
            band_text_color = "#052e16"
            title = (
                f"⚡ SCENARIO 2 — INSTANT HANDOFF → {new_id}"
            )
            ring_color = SUCCESS

        elif recovery_mode == "NO_CANDIDATES_FAILSAFE":

            band_color = "#450a0a"
            band_text_color = "#fecaca"
            title = "🛑 NO CANDIDATES — SWARM ENTERING SAFE MODE"
            ring_color = DANGER

        else:

            band_color = WARNING
            band_text_color = "#3b1e00"
            title = (
                f"🗳 SCENARIO 1 — FULL ELECTION → {new_id}"
            )
            ring_color = WARNING

        self.show_top_banner(
            "recovery_visual",
            title,
            band_color,
            text_color=band_text_color
        )

        if old_pos is not None:

            self.canvas.create_oval(
                old_pos["x"] - 34,
                old_pos["y"] - 34,
                old_pos["x"] + 34,
                old_pos["y"] + 34,
                outline=DANGER,
                width=3,
                dash=(4, 3),
                tags="recovery_visual"
            )

            self.canvas.create_text(
                old_pos["x"],
                old_pos["y"] - 52,
                text=f"{old_id} — LEADER FAILED",
                fill=DANGER,
                font=("Segoe UI", 8, "bold"),
                tags="recovery_visual"
            )

        if old_pos is not None and new_pos is not None:

            self.canvas.create_line(
                old_pos["x"],
                old_pos["y"],
                new_pos["x"],
                new_pos["y"],
                fill=ring_color,
                width=2,
                dash=(6, 3),
                arrow="last",
                tags="recovery_visual"
            )

        if new_pos is not None:

            self.canvas.create_oval(
                new_pos["x"] - 44,
                new_pos["y"] - 44,
                new_pos["x"] + 44,
                new_pos["y"] + 44,
                outline=ring_color,
                width=3,
                tags="recovery_visual"
            )

            self.canvas.create_text(
                new_pos["x"],
                new_pos["y"] + 60,
                text=(
                    "NEW LEADER (INSTANT HANDOFF)"
                    if recovery_mode == "INSTANT_HANDOFF"
                    else "NEW LEADER (FULL ELECTION)"
                ),
                fill=ring_color,
                font=("Segoe UI", 8, "bold"),
                tags="recovery_visual"
            )

        self.root.after(
            2800,
            lambda: self.canvas.delete("recovery_visual")
        )

    def fail_leader_and_elect(self, forced_scenario=None):
        """
        forced_scenario:
          None        -> automatic (real behavior): Scenario 2
                         instant handoff if a Deputy is
                         online, otherwise Scenario 1 full
                         election.
          "scenario1" -> demo mode: force the FULL ELECTION
                         path, ignoring any pre-designated
                         Deputy, so this can be shown on its
                         own.
          "scenario2" -> demo mode: force the INSTANT
                         HANDOFF path. Requires an online,
                         authorized Deputy to already be on
                         file; otherwise this is refused with
                         a warning instead of silently
                         falling back to Scenario 1.
        """

        current_leader_id = (
            self.simulation.leader_id
        )

        current_leader = (
            self.security_drones.get(
                current_leader_id
            )
        )

        if current_leader is None:

            messagebox.showwarning(
                "Leader Election",
                "There is no active Leader."
            )
            return

        if self.auth_in_progress:

            messagebox.showwarning(
                "Leader Election",
                "Wait until the current authentication "
                "operation finishes."
            )
            return

        # Only authenticated, online Member UAVs are eligible.
        # This follows the project's Leader Re-election design:
        # authenticated Members compare Battery, Trust, Signal,
        # and CPU capability.
        members = [
            drone
            for drone_id, drone
            in self.security_drones.items()
            if (
                drone_id != current_leader_id
                and drone.online
                and drone.role == "member"
                and drone.authorized
            )
        ]

        if not members:

            messagebox.showwarning(
                "Leader Election",
                "No available Member UAV can become Leader."
            )
            return

        old_id = current_leader.drone_id

        old_pos = self.simulation.get_position(
            old_id
        )

        self.add_event(
            f"[FAILURE] {old_id} has FAILED and is leaving "
            "the active swarm.",
            "warning"
        )

        # ----------------------------------------------------
        # Two-scenario recovery engine.
        #
        # Scenario 2 first: if a Deputy was pre-designated
        # (continuously, while the swarm was healthy) and it
        # is still online, hand over to it INSTANTLY - no
        # score recomputation at failure time.
        #
        # Scenario 1 fallback: if there is no usable Deputy,
        # fall back to the full weighted-score election.
        # ----------------------------------------------------

        deputy = self.security_drones.get(
            self.deputy_leader_id
        )

        # ----------------------------------------------------
        # Forced demo scenarios (for showing both recovery
        # paths on demand, e.g. during a presentation).
        # ----------------------------------------------------

        if forced_scenario == "scenario2":

            deputy_ready = (
                deputy is not None
                and deputy.drone_id != current_leader_id
                and getattr(deputy, "online", False)
                and getattr(deputy, "authorized", False)
            )

            if not deputy_ready:

                messagebox.showwarning(
                    "Scenario 2 - Instant Handoff",
                    "No online, authenticated Deputy is on "
                    "file right now, so Scenario 2 cannot be "
                    "demonstrated. Let a Deputy be "
                    "designated first (authenticate Member "
                    "UAVs so one gets picked as Deputy), then "
                    "try again."
                )
                return

            self.add_event(
                "[DEMO] Forcing SCENARIO 2 - INSTANT HANDOFF "
                "for demonstration.",
                "info"
            )

        elif forced_scenario == "scenario1":

            self.add_event(
                "[DEMO] Forcing SCENARIO 1 - FULL ELECTION "
                "for demonstration (ignoring any "
                "pre-designated Deputy).",
                "info"
            )

            # Ignoring the Deputy makes handle_leader_failure()
            # fall straight into the full weighted-score
            # election branch.
            deputy = None

        try:

            election = LeaderElection()

            # Show the real values and scores for ALL eligible
            # candidates so the choice is transparent either
            # way.
            self.display_election_candidates(
                election,
                members
            )

            if deputy is not None:

                self.add_event(
                    f"[RECOVERY] Pre-designated Deputy on "
                    f"file: {deputy.drone_id}.",
                    "info"
                )

            else:

                self.add_event(
                    "[RECOVERY] No Deputy on file - will use "
                    "full election.",
                    "info"
                )

            start = time.perf_counter()

            # IMPORTANT:
            # handle_leader_failure() tries the Scenario 2
            # instant handoff first, and only performs the
            # Scenario 1 max(candidates, key=calculate_score)
            # election if the Deputy is unavailable.
            new_leader, recovery_mode = (
                election.handle_leader_failure(
                    current_leader,
                    members,
                    deputy
                )
            )

            elapsed = (
                time.perf_counter()
                - start
            ) * 1000

        except Exception as error:

            self.add_event(
                f"[ELECTION] Recovery error: {error}",
                "attack"
            )
            return

        self.last_recovery_mode = recovery_mode
        self.update_deputy_panel()

        if new_leader is None:

            self.add_event(
                "[ELECTION] No new Leader selected "
                f"({recovery_mode}).",
                "attack"
            )

            if recovery_mode == "NO_CANDIDATES_FAILSAFE":

                self.add_event(
                    "[FAILSAFE] Swarm entering SAFE MODE: "
                    "hold position, notify Base Station, "
                    "retry election periodically.",
                    "warning"
                )

            self.show_recovery_visual(
                recovery_mode,
                old_id,
                old_pos
            )

            return

        new_id = new_leader.drone_id

        winning_score = election.calculate_score(
            new_leader
        )

        if recovery_mode == "INSTANT_HANDOFF":

            self.add_event(
                f"[RECOVERY] SCENARIO 2 - INSTANT HANDOFF to "
                f"pre-designated Deputy {new_id} "
                f"(score={winning_score:.2f}). No "
                "re-computation was needed.",
                "success"
            )

        else:

            self.add_event(
                f"[RECOVERY] SCENARIO 1 - FULL ELECTION. "
                f"Highest weighted score: "
                f"{new_id} = {winning_score:.2f}.",
                "success"
            )

        self.add_event(
            f"[ELECTION] Winner factors: "
            f"Battery={new_leader.battery:.2f}, "
            f"Trust={new_leader.trust_score:.2f}, "
            f"Signal={new_leader.signal_quality:.2f}, "
            f"CPU={new_leader.cpu_capability:.2f}.",
            "success"
        )

        # ----------------------------------------------------
        # IMPORTANT:
        # The failed Leader is completely withdrawn from the
        # active round. It is NOT kept as an offline Member.
        #
        # First point the simulation at the new Leader, then
        # remove the old Leader from the visual swarm.
        # ----------------------------------------------------

        if hasattr(
            self.simulation,
            "drones"
        ):

            if new_id in self.simulation.drones:

                self.simulation.drones[
                    new_id
                ]["role"] = "leader"

                self.simulation.drones[
                    new_id
                ]["online"] = True

                self.simulation.drones[
                    new_id
                ]["authenticated"] = True

            # Set the new Leader BEFORE removing the old one.
            # This prevents remove_drone() from clearing the
            # newly elected Leader.
            self.simulation.leader_id = new_id

        # Mark the old security identity as failed first.
        current_leader.online = False
        current_leader.authorized = False

        # Remove old Leader from the active security registry.
        self.security_drones.pop(
            old_id,
            None
        )

        # Remove old Leader from Base Station's trusted
        # active registry as well, if that registry exists.
        if hasattr(
            self.base_station,
            "registered_drones"
        ):

            self.base_station.registered_drones.pop(
                old_id,
                None
            )

        # Remove old Leader from the visual simulation.
        old_removed = False

        try:

            old_removed = bool(
                self.simulation.remove_drone(
                    old_id
                )
            )

        except Exception as error:

            self.add_event(
                f"[RECOVERY] Could not remove failed "
                f"{old_id} from visualization: {error}",
                "attack"
            )

        if old_removed:

            self.add_event(
                f"[RECOVERY] {old_id} removed from the "
                "active swarm round.",
                "success"
            )

        else:

            self.add_event(
                f"[RECOVERY] {old_id} was withdrawn from "
                "security state; visual removal returned False.",
                "warning"
            )

        # ----------------------------------------------------
        # New Leader becomes the only active Leader.
        # ----------------------------------------------------

        new_leader.role = "leader"
        new_leader.online = True
        new_leader.authorized = True

        new_pos = self.simulation.get_position(
            new_id
        )

        self.show_recovery_visual(
            recovery_mode,
            old_id,
            old_pos,
            new_id,
            new_pos
        )

        if new_id in self.security_drones:

            self.security_drones[
                new_id
            ] = new_leader

        self.withdrawn_leaders.append(
            {
                "drone_id": old_id,
                "replacement": new_id,
                "time_ms": elapsed,
            }
        )

        self.election_history.append(
            {
                "old": old_id,
                "new": new_id,
                "latency": elapsed,
                "score": winning_score,
            }
        )

        self.selected_drone = new_id

        self.add_event(
            f"[ELECTION] New Leader selected: {new_id} "
            f"({recovery_mode}).",
            "success"
        )

        self.add_event(
            "[ELECTION] Weights: "
            "Battery 30% | Trust 30% | "
            "Signal 20% | CPU 20%.",
            "info"
        )

        self.add_event(
            f"[RECOVERY] Recovery latency: "
            f"{elapsed:.4f} ms "
            f"({'instant handoff' if recovery_mode == 'INSTANT_HANDOFF' else 'full election'}).",
            "info"
        )

        self.add_event(
            f"[RECOVERY] Active swarm leadership changed: "
            f"{old_id} -> {new_id}.",
            "success"
        )

        self.add_event(
            f"[RECOVERY] {old_id} is no longer part of "
            "the active round and cannot participate "
            "in future elections.",
            "warning"
        )

        # Reset authentication because the communication
        # authority has changed.
        self.auth_state = (
            self.default_auth_state()
        )

        self.update_auth_panel()

        # A new Deputy must be designated for the NEW Leader
        # (the old Deputy may have just become the Leader
        # itself). Clear it now; it will be recomputed as
        # remaining Members re-authenticate below.
        self.deputy_leader_id = None
        self.update_deputy_panel()

        # Automatically authenticate one remaining Member
        # with the new Leader.
        self.root.after(
            500,
            self.authenticate_first_available_member
        )

    def authenticate_first_available_member(self):

        leader_id = (
            self.simulation.leader_id
        )

        for drone_id, drone in (
            self.security_drones.items()
        ):

            if (
                drone_id != leader_id
                and drone.online
            ):

                self.selected_drone = drone_id

                self.add_event(
                    f"[RECOVERY] Re-authenticating "
                    f"{drone_id} with new Leader "
                    f"{leader_id}.",
                    "info"
                )

                self.authenticate_member(
                    drone_id
                )

                return

    # ========================================================
    # SIMULATION
    # ========================================================

    def toggle_simulation(self):

        self.running = (
            not self.running
        )

        if self.running:

            self.pause_button.config(
                text="Pause Simulation"
            )

            self.add_event(
                "[SYSTEM] Swarm movement resumed.",
                "info"
            )

        else:

            self.pause_button.config(
                text="Resume Simulation"
            )

            self.add_event(
                "[SYSTEM] Swarm movement paused.",
                "warning"
            )

    # ========================================================
    # UAV SELECTION
    # ========================================================

    def select_drone(self, event):

        drones = (
            self.simulation.get_drones()
        )

        closest = None
        closest_distance = 65

        for drone_id, drone in (
            drones.items()
        ):

            dx = (
                event.x - drone["x"]
            )

            dy = (
                event.y - drone["y"]
            )

            distance = (
                dx * dx + dy * dy
            ) ** 0.5

            if distance < closest_distance:

                closest_distance = distance
                closest = drone_id

        if closest:

            self.selected_drone = closest

            self.update_selected_drone()

            self.add_event(
                f"[INFO] Selected {closest}.",
                "info"
            )

    def update_selected_drone(self):

        if self.selected_drone is None:
            return

        if not hasattr(
            self,
            "canvas"
        ):
            return

        drone = (
            self.simulation.get_drone(
                self.selected_drone
            )
        )

        security_drone = (
            self.security_drones.get(
                self.selected_drone
            )
        )

        if drone is None:

            self.selected_drone = None
            return

        # This compact overlay is shown on the canvas.
        self.canvas.delete(
            "selected_info"
        )

        authorized = (
            security_drone.authorized
            if security_drone is not None
            else False
        )

        self.canvas.create_rectangle(
            12,
            12,
            225,
            98,
            fill=PANEL_DARK,
            outline=LINE,
            tags="selected_info"
        )

        text = (
            f"SELECTED: {self.selected_drone}\n"
            f"ROLE: {drone['role'].upper()}\n"
            f"ONLINE: "
            f"{'YES' if drone['online'] else 'NO'}\n"
            f"AUTHENTICATED: "
            f"{'YES' if authorized else 'NO'}\n"
            f"X={drone['x']:.1f}  Y={drone['y']:.1f}"
        )

        self.canvas.create_text(
            22,
            22,
            anchor="nw",
            text=text,
            fill=TEXT,
            font=("Consolas", 8),
            tags="selected_info"
        )

    # ========================================================
    # BASE STATION (TRUST ROOT / CERTIFICATE AUTHORITY)
    # ========================================================
    #
    # The Base Station is the real trust anchor in the code
    # (it issues certificates in base_station.py and is the
    # authority every certificate is verified against), but
    # it previously had no on-canvas presence at all. It is
    # now drawn as a fixed ground station, permanently linked
    # to the current Leader by a "TRUST ANCHOR" line, so its
    # role is visible, not just implied by the code.

    def base_station_canvas_pos(self):

        # Fixed x margin, but y is computed from the ACTUAL
        # canvas height. The old hardcoded (100, 520) assumed
        # a tall canvas; on a shorter canvas (smaller window /
        # different layout) y=520 fell below the visible area,
        # so the Base Station was drawn but never seen.

        height = self.canvas.winfo_height()

        if height < 200:
            # Widget not laid out yet (e.g. first frame).
            height = 600

        by = min(height - 90, 560)
        by = max(by, 300)

        return (100, by)

    def draw_base_station(self):

        self.canvas.delete("base_station")

        bx, by = self.base_station_canvas_pos()

        leader_id = self.simulation.leader_id

        leader_pos = (
            self.simulation.get_position(leader_id)
            if leader_id
            else None
        )

        # Trust-anchor link to the current Leader. This is the
        # real relationship: the Base Station is who issued
        # the Leader's certificate and who every signature is
        # ultimately checked against.
        if leader_pos is not None:

            self.canvas.create_line(
                bx, by - 10,
                leader_pos["x"], leader_pos["y"],
                fill=STATION,
                width=1,
                dash=(2, 4),
                tags="base_station"
            )

            self.canvas.create_text(
                (bx + leader_pos["x"]) / 2,
                (by + leader_pos["y"]) / 2 - 10,
                text="TRUST ANCHOR",
                fill=STATION,
                font=("Consolas", 6, "bold"),
                tags="base_station"
            )

        # Compound / restricted ground pad.
        self.canvas.create_rectangle(
            bx - 48, by - 4,
            bx + 48, by + 30,
            fill="#0a1f1c",
            outline=STATION,
            width=1,
            tags="base_station"
        )

        # Antenna mast + dish.
        self.canvas.create_line(
            bx, by - 4,
            bx, by - 54,
            fill=STATION,
            width=2,
            tags="base_station"
        )

        for radius in (7, 15, 23):

            self.canvas.create_oval(
                bx - radius, by - 58 - radius,
                bx + radius, by - 58 + radius,
                outline=STATION,
                width=1,
                tags="base_station"
            )

        self.canvas.create_oval(
            bx - 5, by - 63,
            bx + 5, by - 53,
            fill=STATION,
            outline="",
            tags="base_station"
        )

        # Station building.
        self.canvas.create_rectangle(
            bx - 32, by - 2,
            bx + 32, by + 24,
            fill="#0f2e2a",
            outline=STATION,
            width=1,
            tags="base_station"
        )

        self.canvas.create_text(
            bx, by + 11,
            text="CA",
            fill=STATION,
            font=("Segoe UI", 9, "bold"),
            tags="base_station"
        )

        self.canvas.create_text(
            bx, by + 40,
            text="BASE STATION",
            fill=STATION,
            font=("Segoe UI", 8, "bold"),
            tags="base_station"
        )

        self.canvas.create_text(
            bx, by + 53,
            text=(
                f"{self.base_station.station_id} · "
                "CERT AUTHORITY · "
                f"{len(self.base_station.registered_drones)} "
                "registered"
            ),
            fill=SECONDARY,
            font=("Consolas", 7),
            tags="base_station"
        )

    # ========================================================
    # TOP BANNER (ATTACK / RECOVERY MOMENT)
    # ========================================================
    #
    # A full-width strip across the top of the canvas so the
    # exact moment of an attack, or a leadership recovery, is
    # unmissable - not just a line buried in the event log.

    def show_top_banner(
        self,
        tag,
        title,
        color,
        text_color="white",
        subtitle=None
    ):

        self.canvas.delete(tag)

        width = max(
            self.canvas.winfo_width(),
            900
        )

        height = 42 if subtitle else 34

        self.canvas.create_rectangle(
            0, 0, width, height,
            fill=color,
            outline="",
            tags=tag
        )

        self.canvas.create_text(
            width / 2,
            17 if subtitle else height / 2,
            text=title,
            fill=text_color,
            font=("Segoe UI", 12, "bold"),
            tags=tag
        )

        if subtitle:

            self.canvas.create_text(
                width / 2,
                33,
                text=subtitle,
                fill=text_color,
                font=("Segoe UI", 8, "bold"),
                tags=tag
            )

        # Keep it on top of everything else drawn this frame.
        self.canvas.tag_raise(tag)

    def clear_top_banner(self, tag):

        self.canvas.delete(tag)

    # ========================================================
    # DRAW CONNECTIONS
    # ========================================================

    def draw_connections(self):

        self.canvas.delete(
            "connection"
        )

        leader_id = (
            self.simulation.leader_id
        )

        if leader_id is None:
            return

        leader_position = (
            self.simulation.get_position(
                leader_id
            )
        )

        if leader_position is None:
            return

        for drone_id, drone in (
            self.simulation.get_drones().items()
        ):

            if drone_id == leader_id:
                continue

            security_drone = (
                self.security_drones.get(
                    drone_id
                )
            )

            authenticated = (
                security_drone is not None
                and security_drone.authorized
            )

            color = (
                "#166534"
                if authenticated
                else LINE
            )

            width = (
                2
                if authenticated
                else 1
            )

            self.canvas.create_line(
                leader_position["x"],
                leader_position["y"],
                drone["x"],
                drone["y"],
                fill=color,
                width=width,
                dash=(6, 4),
                tags="connection"
            )

    # ========================================================
    # DRAW UAV ICON
    # ========================================================

    def draw_drone_icon(
        self,
        x,
        y,
        drone_id,
        is_leader,
        is_selected,
        authenticated,
        online
    ):

        tag = f"drone_{drone_id}"

        body = LEADER if is_leader else MEMBER
        body_dark = "#a16207" if is_leader else "#087f91"

        if not online:
            body = MUTED
            body_dark = "#334155"

        # Smaller footprint, closer to the reference dashboard.
        if is_selected:
            self.canvas.create_oval(
                x - 31, y - 31,
                x + 31, y + 31,
                outline=PURPLE,
                width=2,
                tags=(tag, "drone")
            )

        if authenticated and online:
            self.canvas.create_oval(
                x - 27, y - 27,
                x + 27, y + 27,
                outline=SUCCESS,
                width=1,
                dash=(4, 3),
                tags=(tag, "drone")
            )

        # Four compact arms.
        for dx, dy in (
            (-19, -19),
            (19, -19),
            (-19, 19),
            (19, 19)
        ):
            self.canvas.create_line(
                x, y,
                x + dx, y + dy,
                fill="#475569",
                width=3,
                tags=(tag, "drone")
            )

        motors = (
            (x - 21, y - 21),
            (x + 21, y - 21),
            (x - 21, y + 21),
            (x + 21, y + 21)
        )

        for mx, my in motors:

            self.canvas.create_oval(
                mx - 5, my - 5,
                mx + 5, my + 5,
                fill="#1e293b",
                outline=body,
                width=1,
                tags=(tag, "drone")
            )

            # Small propeller.
            self.canvas.create_oval(
                mx - 11, my - 2,
                mx + 11, my + 2,
                fill="#64748b",
                outline="",
                tags=(tag, "drone")
            )

            self.canvas.create_oval(
                mx - 2, my - 11,
                mx + 2, my + 11,
                fill="#64748b",
                outline="",
                tags=(tag, "drone")
            )

            self.canvas.create_oval(
                mx - 2, my - 2,
                mx + 2, my + 2,
                fill="#cbd5e1",
                outline="",
                tags=(tag, "drone")
            )

        # Compact central body.
        self.canvas.create_oval(
            x - 13, y - 10,
            x + 13, y + 10,
            fill=body_dark,
            outline="white",
            width=1,
            tags=(tag, "drone")
        )

        self.canvas.create_polygon(
            x, y - 13,
            x + 7, y - 2,
            x - 7, y - 2,
            fill=body,
            outline="white",
            width=1,
            tags=(tag, "drone")
        )

        # Camera / sensor.
        self.canvas.create_oval(
            x - 5, y + 1,
            x + 5, y + 10,
            fill="#020617",
            outline="#94a3b8",
            width=1,
            tags=(tag, "drone")
        )

        self.canvas.create_oval(
            x - 2, y + 4,
            x + 2, y + 8,
            fill="#38bdf8",
            outline="",
            tags=(tag, "drone")
        )

        if is_leader:
            self.canvas.create_text(
                x,
                y - 38,
                text="★",
                fill=LEADER,
                font=("Segoe UI", 10, "bold"),
                tags=(tag, "drone")
            )

        # Identity labels kept close to the drone.
        self.canvas.create_text(
            x,
            y + 34,
            text=drone_id,
            fill=TEXT,
            font=("Segoe UI", 7, "bold"),
            tags=(tag, "drone")
        )

        self.canvas.create_text(
            x,
            y + 47,
            text="LEADER" if is_leader else "MEMBER",
            fill=LEADER if is_leader else SECONDARY,
            font=("Segoe UI", 6, "bold"),
            tags=(tag, "drone")
        )

        if authenticated and online:
            self.canvas.create_oval(
                x + 17, y - 28,
                x + 28, y - 17,
                fill=SUCCESS,
                outline="white",
                width=1,
                tags=(tag, "drone")
            )

            self.canvas.create_text(
                x + 22.5,
                y - 22.5,
                text="✓",
                fill="white",
                font=("Segoe UI", 6, "bold"),
                tags=(tag, "drone")
            )

        if not online:
            self.canvas.create_oval(
                x + 17, y - 28,
                x + 28, y - 17,
                fill=DANGER,
                outline="white",
                width=1,
                tags=(tag, "drone")
            )

            self.canvas.create_text(
                x + 22.5,
                y - 22.5,
                text="!",
                fill="white",
                font=("Segoe UI", 6, "bold"),
                tags=(tag, "drone")
            )

    # ========================================================
    # DRAW ALL UAVs
    # ========================================================

    def draw_drones(self):

        self.canvas.delete(
            "drone"
        )

        drones = (
            self.simulation.get_drones()
        )

        leader_id = (
            self.simulation.leader_id
        )

        for drone_id, drone in (
            drones.items()
        ):

            security_drone = (
                self.security_drones.get(
                    drone_id
                )
            )

            authenticated = (
                security_drone is not None
                and security_drone.authorized
            )

            self.draw_drone_icon(
                x=drone["x"],
                y=drone["y"],
                drone_id=drone_id,
                is_leader=(
                    drone_id == leader_id
                ),
                is_selected=(
                    drone_id == self.selected_drone
                ),
                authenticated=authenticated,
                online=drone["online"]
            )

    # ========================================================
    # EMPTY SWARM
    # ========================================================

    def draw_empty_message(self):

        if (
            self.simulation.drone_count()
            != 0
        ):
            return

        self.canvas.create_text(
            460,
            270,
            text="NO UAVs DEPLOYED",
            fill=TEXT,
            font=("Segoe UI", 21, "bold"),
            tags="drone"
        )

        self.canvas.create_text(
            460,
            310,
            text=(
                "Use '+ Add Leader' to initialize "
                "the military drone swarm"
            ),
            fill=SECONDARY,
            font=("Segoe UI", 11),
            tags="drone"
        )

    # ========================================================
    # STATISTICS
    # ========================================================

    def update_statistics(self):

        drones = (
            self.simulation.get_drones()
        )

        total = len(
            drones
        )

        online = sum(
            1
            for drone in drones.values()
            if drone["online"]
        )

        authenticated = sum(
            1
            for drone_id in drones
            if (
                drone_id in self.security_drones
                and self.security_drones[
                    drone_id
                ].authorized
            )
        )

        blocked = sum(
            1
            for result in (
                self.attack_results.values()
            )
            if result == "DETECTED / BLOCKED"
        )

        if blocked == 4:

            security_status = "SECURE"

        elif blocked > 0:

            security_status = "TESTED"

        else:

            security_status = "READY"

        self.total_stat.config(
            text=f"TOTAL UAVs\n{total} / {MAX_DRONES}"
        )

        self.online_stat.config(
            text=f"ONLINE\n{online}"
        )

        self.auth_stat.config(
            text=f"AUTHENTICATED\n{authenticated}"
        )

        self.attack_stat.config(
            text=f"ATTACKS BLOCKED\n{blocked} / 4"
        )

        self.security_stat.config(
            text=f"SECURITY STATUS\n{security_status}"
        )

        self.leader_status.config(
            text=(
                "LEADER: "
                f"{self.simulation.leader_id or 'NONE'}"
            )
        )

    # ========================================================
    # MAIN UPDATE LOOP
    # ========================================================

    def update_dashboard(self):

        if self.running:

            try:

                self.simulation.update(
                    0.05
                )

            except Exception:
                pass

        try:

            self.draw_connections()
            self.draw_base_station()
            self.draw_drones()
            self.draw_empty_message()
            self.update_statistics()
            self.update_selected_drone()

        except Exception as error:

            if not getattr(
                self,
                "_dashboard_error_logged",
                False
            ):

                self._dashboard_error_logged = True

                self.add_event(
                    f"[SYSTEM] Dashboard update error: "
                    f"{error}",
                    "attack"
                )

        self.root.after(
            50,
            self.update_dashboard
        )


# ============================================================
# ENTRY POINT
# ============================================================

def main():

    print("=" * 70)
    print("          SWARMAUTH DASHBOARD STARTING")
    print("=" * 70)

    root = None

    try:

        root = tk.Tk()

        print(
            "[OK] Tkinter initialized."
        )

        app = SwarmAuthDashboard(
            root
        )

        print(
            "[OK] Dashboard initialized."
        )

        root.protocol(
            "WM_DELETE_WINDOW",
            root.destroy
        )

        print(
            "[OK] Starting Tkinter main loop..."
        )

        root.mainloop()

        print(
            "[INFO] Dashboard closed."
        )

    except Exception as error:

        print()
        print("=" * 70)
        print("SWARMAUTH DASHBOARD ERROR")
        print("=" * 70)

        print(
            f"{type(error).__name__}: {error}"
        )

        import traceback

        traceback.print_exc()

        if root is not None:

            try:

                messagebox.showerror(
                    "SwarmAuth Dashboard Error",
                    f"{type(error).__name__}: {error}"
                )

            except Exception:
                pass


if __name__ == "__main__":
    main()