from __future__ import annotations

from dataclasses import dataclass, field

@dataclass
class SniffConfig:
    # Interface
    interface:           str   = ""
    # Protocol filters
    http_only:           bool  = False
    dns_only:            bool  = False
    tls_only:            bool  = False
    arp_only:            bool  = False
    icmp_only:           bool  = False
    port:                list  = field(default_factory=list)
    host:                str   = ""
    net:                 str   = ""
    bpf:                 str   = ""
    # Stop conditions
    duration:            int   = 0
    count:               int   = 0
    # Output
    mask_output:         bool  = False
    mask_salt:           str   = "owlos-default-salt"
    lab_mode:            bool  = False
    quiet:               bool  = False
    verbose:             bool  = False
    # Encryption
    encrypt:             bool  = False
    encrypt_password:    str   = ""
    # Export
    json_path:           str   = ""
    csv_path:            str   = ""
    export_interval:     int   = 0
    # Logging
    log_path:            str   = ""
    sensitive_log:       str   = ""
    # Web
    web:                 str   = ""
    # Daemon
    daemon:              bool  = False
    pid_file:            str   = ""
    # Performance
    show_top:            int   = 10
    batch_size:          int   = 200
    batch_interval:      float = 0.5
    queue_size:          int   = 8000
    max_events:          int   = 5000
    flush_interval:      float = 2.0
    enable_early_filter: bool  = False
    early_drop_non_tcp_udp: bool = False
    # Threat detection
    scan_window:         int   = 10
    scan_threshold:      int   = 40
    arp_flood_window:    int   = 5
    arp_flood_threshold: int   = 30
    icmp_flood_threshold:int   = 100
    max_sessions:        int   = 8000
    # Alerts
    alert_on_scan:       bool  = True
    alert_on_arp:        bool  = True
    alert_on_flood:      bool  = True
    # DB
    save_to_db:          bool  = True

_CFG = SniffConfig()
