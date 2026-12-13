"""Live network traffic capture, feature extraction, and ML classification.

This module captures packets from a network interface using scapy, assembles
them into 5-tuple flows, extracts the same 77 numeric CIC-IDS2017-style
features used during training, and feeds them to the loaded ML model.

Usage
-----
    from modules.network_monitor import NetworkMonitor
    monitor = NetworkMonitor(model, feature_names, attack_threshold)
    monitor.start("Wi-Fi")          # or "Ethernet", "eth0", etc.
    monitor.stop()

The monitor runs in a background daemon thread. Each classified flow is passed
to an optional callback (on_flow) and stored in a thread-safe ring buffer
accessible via monitor.recent_flows().
"""

import threading
import time
from collections import deque
from datetime import datetime

# ---------------------------------------------------------------------------
# Scapy import – gracefully degrade when scapy is not installed so the rest
# of the application can still run without live-capture support.
# ---------------------------------------------------------------------------
try:
    from scapy.all import IP, TCP, UDP, ICMP, sniff, conf as scapy_conf

    SCAPY_AVAILABLE = True
except ImportError:
    SCAPY_AVAILABLE = False

import numpy as np
import pandas as pd

# Re-use the same column-cleaning helpers used during training.
from train_model import map_attack_category, numeric_features, ID_COLUMNS

# ---------------------------------------------------------------------------
# Flow tracking
# ---------------------------------------------------------------------------

_FLOW_TIMEOUT_SECONDS = 30  # idle flow expiry
_MAX_PACKETS_PER_FLOW = 500  # cap per-flow memory
_RING_BUFFER_SIZE = 500      # recent classified flows kept in memory


class _FlowKey:
    """Canonical 5-tuple that is symmetric for forward/backward directions."""

    __slots__ = ("src_ip", "dst_ip", "src_port", "dst_port", "protocol")

    def __init__(self, src_ip, dst_ip, src_port, dst_port, protocol):
        self.src_ip = src_ip
        self.dst_ip = dst_ip
        self.src_port = src_port
        self.dst_port = dst_port
        self.protocol = protocol

    def canonical(self):
        """Return a tuple that is the same regardless of direction."""
        a = (self.src_ip, self.src_port)
        b = (self.dst_ip, self.dst_port)
        if a > b:
            a, b = b, a
        return (a, b, self.protocol)

    def __eq__(self, other):
        return self.canonical() == other.canonical()

    def __hash__(self):
        return hash(self.canonical())


class _FlowRecord:
    """Accumulates per-packet statistics for one bidirectional flow."""

    def __init__(self, key: _FlowKey, first_ts: float):
        self.key = key
        self.first_ts = first_ts
        self.last_ts = first_ts

        # Direction-aware packet lists (sizes in bytes, IAT in ms)
        self._fwd_sizes: list[int] = []
        self._bwd_sizes: list[int] = []
        self._fwd_iats: list[float] = []
        self._bwd_iats: list[float] = []
        self._all_sizes: list[int] = []
        self._all_iats: list[float] = []

        # Flag counters
        self._flags = {f: 0 for f in ("SYN", "FIN", "RST", "PSH", "ACK", "URG", "ECE", "CWR")}

        # Window sizes (TCP)
        self._fwd_win: list[int] = []
        self._bwd_win: list[int] = []

        self._packet_count = 0
        self._fwd_header_len = 0
        self._bwd_header_len = 0
        self._fwd_last_ts: float | None = None
        self._bwd_last_ts: float | None = None

    def add_packet(self, pkt_size: int, is_forward: bool, ts: float, flags: int = 0, header_len: int = 0, win: int = 0):
        if self._packet_count >= _MAX_PACKETS_PER_FLOW:
            return
        self._packet_count += 1
        self.last_ts = ts
        self._all_sizes.append(pkt_size)

        iat_ms = (ts - self.last_ts) * 1000 if self._all_iats else 0.0
        self._all_iats.append(iat_ms)

        if is_forward:
            if self._fwd_last_ts is not None:
                self._fwd_iats.append((ts - self._fwd_last_ts) * 1000)
            self._fwd_last_ts = ts
            self._fwd_sizes.append(pkt_size)
            self._fwd_header_len += header_len
            self._fwd_win.append(win)
        else:
            if self._bwd_last_ts is not None:
                self._bwd_iats.append((ts - self._bwd_last_ts) * 1000)
            self._bwd_last_ts = ts
            self._bwd_sizes.append(pkt_size)
            self._bwd_header_len += header_len
            self._bwd_win.append(win)

        # Decode TCP flags bitmask
        if flags:
            if flags & 0x01: self._flags["FIN"] += 1
            if flags & 0x02: self._flags["SYN"] += 1
            if flags & 0x04: self._flags["RST"] += 1
            if flags & 0x08: self._flags["PSH"] += 1
            if flags & 0x10: self._flags["ACK"] += 1
            if flags & 0x20: self._flags["URG"] += 1
            if flags & 0x40: self._flags["ECE"] += 1
            if flags & 0x80: self._flags["CWR"] += 1

    @property
    def duration_us(self) -> float:
        return max((self.last_ts - self.first_ts) * 1_000_000, 0.0)

    def _safe_stats(self, values: list) -> tuple:
        """Return (max, min, mean, std) or zeros for an empty list."""
        if not values:
            return 0.0, 0.0, 0.0, 0.0
        arr = np.array(values, dtype=float)
        return float(arr.max()), float(arr.min()), float(arr.mean()), float(arr.std())

    def to_feature_dict(self) -> dict:
        """Build the 77-feature dict expected by the trained model."""
        fwd_max, fwd_min, fwd_mean, fwd_std = self._safe_stats(self._fwd_sizes)
        bwd_max, bwd_min, bwd_mean, bwd_std = self._safe_stats(self._bwd_sizes)
        all_max, all_min, all_mean, all_std = self._safe_stats(self._all_sizes)
        _, _, flow_iat_mean, flow_iat_std = self._safe_stats(self._all_iats)
        flow_iat_max = max(self._all_iats) if self._all_iats else 0.0
        flow_iat_min = min(self._all_iats) if self._all_iats else 0.0
        fwd_iat_total = sum(self._fwd_iats)
        _, _, fwd_iat_mean, fwd_iat_std = self._safe_stats(self._fwd_iats)
        fwd_iat_max = max(self._fwd_iats) if self._fwd_iats else 0.0
        fwd_iat_min = min(self._fwd_iats) if self._fwd_iats else 0.0
        bwd_iat_total = sum(self._bwd_iats)
        _, _, bwd_iat_mean, bwd_iat_std = self._safe_stats(self._bwd_iats)
        bwd_iat_max = max(self._bwd_iats) if self._bwd_iats else 0.0
        bwd_iat_min = min(self._bwd_iats) if self._bwd_iats else 0.0

        dur = self.duration_us
        total_fwd = len(self._fwd_sizes)
        total_bwd = len(self._bwd_sizes)
        total_fwd_bytes = sum(self._fwd_sizes)
        total_bwd_bytes = sum(self._bwd_sizes)
        flow_bytes_s = (total_fwd_bytes + total_bwd_bytes) / (dur / 1e6) if dur > 0 else 0.0
        flow_pkts_s = (total_fwd + total_bwd) / (dur / 1e6) if dur > 0 else 0.0
        fwd_pkts_s = total_fwd / (dur / 1e6) if dur > 0 else 0.0
        bwd_pkts_s = total_bwd / (dur / 1e6) if dur > 0 else 0.0
        pkt_len_var = float(np.var(self._all_sizes)) if self._all_sizes else 0.0
        avg_pkt_size = all_mean
        avg_fwd_seg = fwd_mean
        avg_bwd_seg = bwd_mean
        down_up = total_bwd_bytes / total_fwd_bytes if total_fwd_bytes > 0 else 0.0
        init_fwd_win = self._fwd_win[0] if self._fwd_win else 0
        init_bwd_win = self._bwd_win[0] if self._bwd_win else 0

        return {
            "destination_port": self.key.dst_port,
            "flow_duration": dur,
            "total_fwd_packets": total_fwd,
            "total_backward_packets": total_bwd,
            "total_length_of_fwd_packets": total_fwd_bytes,
            "total_length_of_bwd_packets": total_bwd_bytes,
            "fwd_packet_length_max": fwd_max,
            "fwd_packet_length_min": fwd_min,
            "fwd_packet_length_mean": fwd_mean,
            "fwd_packet_length_std": fwd_std,
            "bwd_packet_length_max": bwd_max,
            "bwd_packet_length_min": bwd_min,
            "bwd_packet_length_mean": bwd_mean,
            "bwd_packet_length_std": bwd_std,
            "flow_bytes_s": flow_bytes_s,
            "flow_packets_s": flow_pkts_s,
            "flow_iat_mean": flow_iat_mean,
            "flow_iat_std": flow_iat_std,
            "flow_iat_max": flow_iat_max,
            "flow_iat_min": flow_iat_min,
            "fwd_iat_total": fwd_iat_total,
            "fwd_iat_mean": fwd_iat_mean,
            "fwd_iat_std": fwd_iat_std,
            "fwd_iat_max": fwd_iat_max,
            "fwd_iat_min": fwd_iat_min,
            "bwd_iat_total": bwd_iat_total,
            "bwd_iat_mean": bwd_iat_mean,
            "bwd_iat_std": bwd_iat_std,
            "bwd_iat_max": bwd_iat_max,
            "bwd_iat_min": bwd_iat_min,
            "fwd_psh_flags": self._flags["PSH"] if self._fwd_sizes else 0,
            "bwd_psh_flags": self._flags["PSH"] if self._bwd_sizes else 0,
            "fwd_urg_flags": self._flags["URG"] if self._fwd_sizes else 0,
            "bwd_urg_flags": self._flags["URG"] if self._bwd_sizes else 0,
            "fwd_header_length": self._fwd_header_len,
            "bwd_header_length": self._bwd_header_len,
            "fwd_packets_s": fwd_pkts_s,
            "bwd_packets_s": bwd_pkts_s,
            "min_packet_length": all_min,
            "max_packet_length": all_max,
            "packet_length_mean": all_mean,
            "packet_length_std": all_std,
            "packet_length_variance": pkt_len_var,
            "fin_flag_count": self._flags["FIN"],
            "syn_flag_count": self._flags["SYN"],
            "rst_flag_count": self._flags["RST"],
            "psh_flag_count": self._flags["PSH"],
            "ack_flag_count": self._flags["ACK"],
            "urg_flag_count": self._flags["URG"],
            "cwe_flag_count": self._flags["CWR"],
            "ece_flag_count": self._flags["ECE"],
            "down_up_ratio": down_up,
            "average_packet_size": avg_pkt_size,
            "avg_fwd_segment_size": avg_fwd_seg,
            "avg_bwd_segment_size": avg_bwd_seg,
            "fwd_avg_bytes_bulk": 0.0,
            "fwd_avg_packets_bulk": 0.0,
            "fwd_avg_bulk_rate": 0.0,
            "bwd_avg_bytes_bulk": 0.0,
            "bwd_avg_packets_bulk": 0.0,
            "bwd_avg_bulk_rate": 0.0,
            "subflow_fwd_packets": total_fwd,
            "subflow_fwd_bytes": total_fwd_bytes,
            "subflow_bwd_packets": total_bwd,
            "subflow_bwd_bytes": total_bwd_bytes,
            "init_win_bytes_forward": init_fwd_win,
            "init_win_bytes_backward": init_bwd_win,
            "act_data_pkt_fwd": total_fwd,
            "min_seg_size_forward": fwd_min,
            "active_mean": 0.0,
            "active_std": 0.0,
            "active_max": 0.0,
            "active_min": 0.0,
            "idle_mean": 0.0,
            "idle_std": 0.0,
            "idle_max": 0.0,
            "idle_min": 0.0,
        }


# ---------------------------------------------------------------------------
# Monitor
# ---------------------------------------------------------------------------

class NetworkMonitor:
    """Capture packets, assemble flows, classify with the ML model."""

    def __init__(self, model, feature_names, attack_threshold, on_flow=None):
        """
        Parameters
        ----------
        model           : sklearn Pipeline (the loaded intrusion model)
        feature_names   : list[str] – the 77 feature names expected by model
        attack_threshold: float – probability cutoff for Attack label
        on_flow         : callable(flow_dict) | None – called on each classified flow
        """
        self._model = model
        self._feature_names = feature_names
        self._threshold = attack_threshold
        self._on_flow = on_flow

        self._lock = threading.Lock()
        self._flows: dict[_FlowKey, _FlowRecord] = {}
        self._ring: deque = deque(maxlen=_RING_BUFFER_SIZE)

        self._thread: threading.Thread | None = None
        self._stop_event = threading.Event()
        self._running = False
        self._error: str | None = None

        # Statistics
        self._stats = {
            "packets_captured": 0,
            "flows_classified": 0,
            "attacks_detected": 0,
            "tcp_count": 0,
            "udp_count": 0,
            "icmp_count": 0,
            "other_count": 0,
            "started_at": None,
        }

    # ------------------------------------------------------------------
    # Public API
    # ------------------------------------------------------------------

    @property
    def is_running(self) -> bool:
        return self._running

    @property
    def error(self) -> str | None:
        return self._error

    @property
    def scapy_available(self) -> bool:
        return SCAPY_AVAILABLE

    def start(self, interface: str = None, packet_count: int = 0):
        """Start capturing in a background daemon thread.

        Parameters
        ----------
        interface    : network interface name (None = scapy default)
        packet_count : stop after N packets; 0 = run until stop() is called
        """
        if not SCAPY_AVAILABLE:
            self._error = (
                "scapy is not installed. Run: pip install scapy\n"
                "On Windows, WinPcap or Npcap is also required."
            )
            return False

        if self._running:
            return True

        self._stop_event.clear()
        self._error = None
        self._stats["started_at"] = datetime.utcnow().isoformat()

        self._thread = threading.Thread(
            target=self._capture_loop,
            args=(interface, packet_count),
            daemon=True,
            name="network-monitor",
        )
        self._thread.start()
        self._running = True
        return True

    def stop(self):
        """Signal the capture thread to stop and wait for it."""
        self._stop_event.set()
        self._running = False
        if self._thread is not None:
            self._thread.join(timeout=5)
            self._thread = None
        # Classify any incomplete flows that remain
        with self._lock:
            for flow in list(self._flows.values()):
                self._classify_flow(flow)
            self._flows.clear()

    def recent_flows(self, limit: int = 50) -> list[dict]:
        """Return up to *limit* most-recent classified flows, newest first."""
        with self._lock:
            return list(self._ring)[-limit:][::-1]

    def stats(self) -> dict:
        """Return a snapshot of capture statistics."""
        with self._lock:
            return dict(self._stats)

    # ------------------------------------------------------------------
    # Internal helpers
    # ------------------------------------------------------------------

    def _capture_loop(self, interface, packet_count):
        """Run scapy sniff() in the background thread."""
        try:
            sniff(
                iface=interface,
                prn=self._handle_packet,
                store=False,
                count=packet_count,
                stop_filter=lambda _: self._stop_event.is_set(),
            )
        except Exception as exc:
            self._error = f"Capture failed: {exc}"
        finally:
            self._running = False
            # Flush remaining flows
            with self._lock:
                for flow in list(self._flows.values()):
                    self._classify_flow(flow)
                self._flows.clear()

    def _handle_packet(self, pkt):
        """Process one captured packet: update flow state and check for expiry."""
        if not pkt.haslayer(IP):
            return

        ts = float(pkt.time)
        ip = pkt[IP]
        src_ip = ip.src
        dst_ip = ip.dst
        pkt_len = len(pkt)
        flags = 0
        header_len = ip.ihl * 4 if ip.ihl else 20
        win = 0
        src_port = dst_port = 0

        with self._lock:
            self._stats["packets_captured"] += 1

            if pkt.haslayer(TCP):
                tcp = pkt[TCP]
                src_port = tcp.sport
                dst_port = tcp.dport
                flags = int(tcp.flags)
                win = tcp.window
                header_len += tcp.dataofs * 4 if tcp.dataofs else 20
                self._stats["tcp_count"] += 1
                protocol = 6
            elif pkt.haslayer(UDP):
                udp = pkt[UDP]
                src_port = udp.sport
                dst_port = udp.dport
                header_len += 8
                self._stats["udp_count"] += 1
                protocol = 17
            elif pkt.haslayer(ICMP):
                self._stats["icmp_count"] += 1
                protocol = 1
            else:
                self._stats["other_count"] += 1
                protocol = ip.proto

            key = _FlowKey(src_ip, dst_ip, src_port, dst_port, protocol)
            is_forward = (src_ip, src_port) <= (dst_ip, dst_port)

            if key not in self._flows:
                self._flows[key] = _FlowRecord(key, ts)
            flow = self._flows[key]
            flow.add_packet(pkt_len, is_forward, ts, flags, header_len, win)

            # Expire flows that have been idle for _FLOW_TIMEOUT_SECONDS or ended with FIN/RST
            fin_or_rst = bool(flags & 0x01) or bool(flags & 0x04)
            if fin_or_rst or (ts - flow.last_ts) > _FLOW_TIMEOUT_SECONDS:
                self._classify_flow(flow)
                del self._flows[key]

            # Also expire any old stale flows periodically
            if self._stats["packets_captured"] % 1000 == 0:
                self._expire_stale_flows(ts)

    def _expire_stale_flows(self, now: float):
        """Remove and classify flows idle longer than the timeout."""
        expired = [
            k for k, v in self._flows.items()
            if (now - v.last_ts) > _FLOW_TIMEOUT_SECONDS
        ]
        for k in expired:
            self._classify_flow(self._flows[k])
            del self._flows[k]

    def _classify_flow(self, flow: _FlowRecord):
        """Run the ML model on one completed flow and record the result."""
        try:
            feat_dict = flow.to_feature_dict()
            # Build a single-row DataFrame aligned to model's feature list
            row = {name: feat_dict.get(name, np.nan) for name in self._feature_names}
            df = pd.DataFrame([row])
            # Replace infinities and ensure numeric
            df = df.replace([np.inf, -np.inf], np.nan)

            proba = self._model.predict_proba(df)
            classes = [str(c) for c in self._model.classes_]
            attack_idx = classes.index("Attack") if "Attack" in classes else 0
            attack_score = float(proba[0][attack_idx])
            predicted = "Attack" if attack_score >= self._threshold else "Normal"
            confidence = attack_score if predicted == "Attack" else 1.0 - attack_score

            protocol_map = {6: "TCP", 17: "UDP", 1: "ICMP"}
            protocol_name = protocol_map.get(flow.key.protocol, "Other")

            flow_dict = {
                "timestamp": datetime.utcnow().isoformat(),
                "src_ip": flow.key.src_ip,
                "dst_ip": flow.key.dst_ip,
                "src_port": flow.key.src_port,
                "dst_port": flow.key.dst_port,
                "protocol": protocol_name,
                "packet_count": flow._packet_count,
                "duration_us": round(flow.duration_us, 2),
                "predicted_label": predicted,
                "confidence": round(confidence, 4),
                "attack_score": round(attack_score, 4),
            }

            self._ring.append(flow_dict)
            self._stats["flows_classified"] += 1
            if predicted == "Attack":
                self._stats["attacks_detected"] += 1

            if self._on_flow:
                try:
                    self._on_flow(flow_dict)
                except Exception:
                    pass

        except Exception:
            # Never let a classification error crash the monitor thread
            pass


# ---------------------------------------------------------------------------
# Convenience: list available network interfaces
# ---------------------------------------------------------------------------

def list_interfaces() -> list[dict]:
    """Return a list of available network interfaces for display in the UI."""
    if not SCAPY_AVAILABLE:
        return []
    try:
        from scapy.arch import get_if_list
        from scapy.interfaces import IFACES

        result = []
        for iface_id in get_if_list():
            info = IFACES.get(iface_id)
            name = getattr(info, "name", iface_id) if info else iface_id
            description = getattr(info, "description", "") if info else ""
            result.append({"id": iface_id, "name": name, "description": description})
        return result
    except Exception:
        return []


def get_default_interface() -> str | None:
    """Return the default interface scapy would use, or None."""
    if not SCAPY_AVAILABLE:
        return None
    try:
        return scapy_conf.iface
    except Exception:
        return None
