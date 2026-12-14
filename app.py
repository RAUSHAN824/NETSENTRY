"""
NIDS - PCAP based Network Intrusion Detection (Flask)

- No database: a PCAP is uploaded and analysed, the result comes back as JSON,
  and the temp file is deleted immediately.
- Run:  pip install flask scapy   ->   python app.py   ->   http://127.0.0.1:5000/
"""

import json
import math
import os
import struct
import tempfile
from collections import Counter, defaultdict

from flask import Flask, jsonify, render_template, request
from scapy.all import ARP, DNS, DNSQR, ICMP, IP, TCP, UDP, IPv6, PcapReader, Raw

app = Flask(__name__)  # templates/ and static/ are auto-detected from this file's folder
app.config["MAX_CONTENT_LENGTH"] = 200 * 1024 * 1024  # 200 MB upload limit
ALLOWED_EXT = {".pcap", ".pcapng", ".cap"}
APP_VERSION = "nids-app v4 (supports modified-tcpdump pcap)"  # shown on /health

# ----------------------------- Detection thresholds -----------------------------
CFG = {
    "portscan_ports": 20,         # SYN packets from one source to this many different ports on one target -> port scan
    "hostscan_hosts": 15,         # one source probing the same port on this many different hosts -> host sweep
    "syn_flood": 200,             # this many SYN packets to one destination
    "syn_flood_ack_ratio": 0.2,   # flood if SYN-ACK / SYN is below this
    "bruteforce_attempts": 15,    # this many new connections to one (src, dst, service)
    "icmp_sweep_hosts": 10,       # one source pings this many different hosts
    "icmp_flood": 200,            # this many ICMP echo requests from one source
    "udp_flood": 500,             # this many UDP packets for one (src, dst)
    "dns_long_query": 60,         # query name length (tunnelling suspect)
    "dns_long_count": 10,         # alert when this many long queries are seen
    "dns_query_rate": 300,        # total DNS queries from one source
    "dns_high_entropy": 3.8,      # label entropy (random-looking subdomains)
}

BRUTE_SERVICES = {21: "FTP", 22: "SSH", 23: "Telnet", 445: "SMB", 3389: "RDP",
                  5900: "VNC", 3306: "MySQL", 1433: "MSSQL"}
SUSPICIOUS_PORTS = {4444: "Metasploit default", 1337: "Common backdoor", 31337: "Back Orifice",
                    5555: "Android ADB / RAT", 6667: "IRC (botnet C2)", 9001: "Tor ORPort"}

SEV_ORDER = {"critical": 0, "high": 1, "medium": 2, "low": 3, "info": 4}

# What the Settings page may change: label, help text, allowed range. Anything outside is refused.
THRESHOLD_META = {
    "portscan_ports":      {"group": "Scans", "label": "Port scan: different ports", "type": "int", "min": 5, "max": 1000, "step": 1,
                            "help": "One source sends SYN packets to this many different ports on one target."},
    "hostscan_hosts":      {"group": "Scans", "label": "Host sweep: different hosts", "type": "int", "min": 5, "max": 1000, "step": 1,
                            "help": "One source probes the same port on this many different hosts."},
    "icmp_sweep_hosts":    {"group": "Scans", "label": "Ping sweep: different hosts", "type": "int", "min": 3, "max": 1000, "step": 1,
                            "help": "One source pings this many different hosts."},
    "syn_flood":           {"group": "Floods", "label": "SYN flood: SYN packets", "type": "int", "min": 20, "max": 100000, "step": 10,
                            "help": "This many SYN packets to one destination."},
    "syn_flood_ack_ratio": {"group": "Floods", "label": "SYN flood: reply ratio", "type": "float", "min": 0.01, "max": 1.0, "step": 0.01,
                            "help": "It is a flood only if SYN-ACK replies / SYN packets is below this."},
    "icmp_flood":          {"group": "Floods", "label": "ICMP flood: echo requests", "type": "int", "min": 20, "max": 100000, "step": 10,
                            "help": "This many ICMP echo requests from one source."},
    "udp_flood":           {"group": "Floods", "label": "UDP flood: packets", "type": "int", "min": 50, "max": 1000000, "step": 50,
                            "help": "This many UDP packets for one source and destination."},
    "bruteforce_attempts": {"group": "Login attacks", "label": "Brute force: connection attempts", "type": "int", "min": 3, "max": 1000, "step": 1,
                            "help": "This many new connections to one login service (SSH, FTP, RDP, ...)."},
    "dns_long_query":      {"group": "DNS", "label": "DNS tunnelling: long name length", "type": "int", "min": 20, "max": 255, "step": 1,
                            "help": "A DNS name at least this long counts as a long query."},
    "dns_long_count":      {"group": "DNS", "label": "DNS tunnelling: long queries", "type": "int", "min": 2, "max": 1000, "step": 1,
                            "help": "Alert when this many long queries are seen."},
    "dns_query_rate":      {"group": "DNS", "label": "High DNS volume: queries", "type": "int", "min": 20, "max": 100000, "step": 10,
                            "help": "Total DNS queries from one source."},
    "dns_high_entropy":    {"group": "DNS", "label": "Random-looking names: entropy", "type": "float", "min": 2.0, "max": 5.0, "step": 0.1,
                            "help": "Higher means more random. Normal names score about 2.5 to 3.5."},
}


def parse_thresholds(raw):
    """Turn the 'thresholds' form field into a safe dict. Returns (overrides, error_message)."""
    if not raw:
        return {}, None
    try:
        data = json.loads(raw)
    except ValueError:
        return None, "The threshold settings are not valid JSON."
    if not isinstance(data, dict):
        return None, "The threshold settings must be an object."

    out = {}
    for key, value in data.items():
        meta = THRESHOLD_META.get(key)
        if meta is None:
            return None, f"Unknown threshold: {key}."
        if isinstance(value, bool) or not isinstance(value, (int, float)) or not math.isfinite(value):
            return None, f"{meta['label']} must be a number."
        if not meta["min"] <= value <= meta["max"]:
            return None, f"{meta['label']} must be between {meta['min']} and {meta['max']}."
        out[key] = int(round(value)) if meta["type"] == "int" else float(value)
    return out, None


def entropy(s: str) -> float:
    if not s:
        return 0.0
    c = Counter(s)
    n = len(s)
    return -sum((v / n) * math.log2(v / n) for v in c.values())


def alert(sev, atype, src, dst, desc, count=1, mitre=""):
    return {"severity": sev, "type": atype, "src": src, "dst": dst,
            "description": desc, "count": count, "mitre": mitre}


# ----------------------------- Core analysis -----------------------------
def analyze_pcap(path: str, overrides=None) -> dict:
    cfg = {**CFG, **(overrides or {})}  # defaults + this request's custom thresholds
    total = total_bytes = 0
    first_ts = last_ts = None
    proto = Counter()
    sent_bytes = Counter()
    dst_ports = Counter()
    per_second = Counter()

    syn_ports = defaultdict(lambda: defaultdict(set))   # src -> dst -> {ports}
    syn_hosts = defaultdict(lambda: defaultdict(set))   # src -> port -> {dsts}
    syn_to_dst = Counter()                              # dst -> SYN count
    synack_from = Counter()                             # dst(server) -> SYN-ACK count
    syn_conn = Counter()                                # (src,dst,port) -> SYN count
    odd_scan = defaultdict(Counter)                     # src -> {NULL/XMAS/FIN: n}
    icmp_hosts = defaultdict(set)
    icmp_count = Counter()
    udp_count = Counter()
    arp_map = defaultdict(set)                          # ip -> {mac}
    dns_total = Counter()
    dns_long = defaultdict(list)
    dns_entropy_hits = Counter()
    cleartext = []
    sus_port_hits = Counter()                           # (src,dst,port)

    with PcapReader(path) as reader:
        for pkt in reader:
            total += 1
            plen = len(pkt)
            total_bytes += plen
            ts = float(pkt.time)
            if first_ts is None:
                first_ts = ts
            last_ts = ts
            per_second[int(ts)] += 1

            # ---- ARP ----
            if pkt.haslayer(ARP):
                proto["ARP"] += 1
                a = pkt[ARP]
                if a.op == 2:  # is-at (reply)
                    arp_map[a.psrc].add(a.hwsrc)
                continue

            if pkt.haslayer(IP):
                src, dst = pkt[IP].src, pkt[IP].dst
            elif pkt.haslayer(IPv6):
                src, dst = pkt[IPv6].src, pkt[IPv6].dst
            else:
                proto["Other"] += 1
                continue

            sent_bytes[src] += plen

            # ---- TCP ----
            if pkt.haslayer(TCP):
                proto["TCP"] += 1
                t = pkt[TCP]
                flags = int(t.flags)
                dport = int(t.dport)
                dst_ports[dport] += 1
                syn = flags & 0x02
                ack = flags & 0x10

                if syn and not ack:
                    syn_ports[src][dst].add(dport)
                    syn_hosts[src][dport].add(dst)
                    syn_to_dst[dst] += 1
                    syn_conn[(src, dst, dport)] += 1
                    if dport in SUSPICIOUS_PORTS:
                        sus_port_hits[(src, dst, dport)] += 1
                elif syn and ack:
                    synack_from[src] += 1

                if flags == 0:
                    odd_scan[src]["NULL"] += 1
                elif flags & 0x29 == 0x29:  # FIN+PSH+URG
                    odd_scan[src]["XMAS"] += 1
                elif flags == 0x01:
                    odd_scan[src]["FIN"] += 1

                # cleartext credentials
                if pkt.haslayer(Raw):
                    data = bytes(pkt[Raw].load)
                    if dport == 21 and data[:5].upper() in (b"USER ", b"PASS "):
                        cleartext.append(alert(
                            "high", "Cleartext FTP credentials", src, dst,
                            f"FTP {data[:4].decode(errors='ignore').strip()} command sent in cleartext (unencrypted)",
                            1, "T1552 / T1040"))
                    elif dport in (80, 8080, 8000):
                        low = data.lower()
                        if b"authorization: basic" in low:
                            cleartext.append(alert(
                                "high", "HTTP Basic Auth (cleartext)", src, dst,
                                "HTTP Basic Authorization header found over plain HTTP", 1, "T1040"))
                        elif low.startswith(b"post ") and (b"password=" in low or b"passwd=" in low or b"pwd=" in low):
                            cleartext.append(alert(
                                "high", "Password in HTTP POST", src, dst,
                                "Login form data sent over plain HTTP", 1, "T1040"))
                    elif dport == 23 and data[:1] != b"\xff":
                        pass  # telnet payload - brute-force rule already covers

            # ---- UDP / DNS ----
            elif pkt.haslayer(UDP):
                proto["UDP"] += 1
                u = pkt[UDP]
                dst_ports[int(u.dport)] += 1
                udp_count[(src, dst)] += 1
                if pkt.haslayer(DNS) and pkt.haslayer(DNSQR) and pkt[DNS].qr == 0:
                    proto["DNS"] += 1
                    dns_total[src] += 1
                    try:
                        q = pkt[DNSQR].qname.decode(errors="ignore").rstrip(".")
                    except Exception:
                        q = ""
                    if len(q) >= cfg["dns_long_query"]:
                        dns_long[src].append(q)
                    first_label = q.split(".")[0]
                    if len(first_label) >= 20 and entropy(first_label) >= cfg["dns_high_entropy"]:
                        dns_entropy_hits[src] += 1

            # ---- ICMP ----
            elif pkt.haslayer(ICMP):
                proto["ICMP"] += 1
                if pkt[ICMP].type == 8:  # echo request
                    icmp_hosts[src].add(dst)
                    icmp_count[src] += 1
            else:
                proto["Other"] += 1

    # ----------------------------- Build alerts -----------------------------
    alerts = []

    for src, dsts in syn_ports.items():
        for dst, ports in dsts.items():
            if len(ports) >= cfg["portscan_ports"]:
                alerts.append(alert("high", "Port Scan", src, dst,
                                    f"{src} sent SYN packets to {len(ports)} different ports on {dst}",
                                    len(ports), "T1046 Network Service Discovery"))
    for src, ports in syn_hosts.items():
        for port, hosts in ports.items():
            if len(hosts) >= cfg["hostscan_hosts"]:
                alerts.append(alert("medium", "Host Sweep (TCP)", src, f"{len(hosts)} hosts",
                                    f"{src} probed {len(hosts)} different hosts on port {port}",
                                    len(hosts), "T1046 Network Service Discovery"))

    for dst, n in syn_to_dst.items():
        if n >= cfg["syn_flood"]:
            ratio = synack_from.get(dst, 0) / n
            if ratio < cfg["syn_flood_ack_ratio"]:
                alerts.append(alert("critical", "SYN Flood (DoS)", "multiple", dst,
                                    f"{dst} received {n} SYN packets, SYN-ACK ratio only {ratio:.0%}",
                                    n, "T1499 Endpoint DoS"))

    for (src, dst, port), n in syn_conn.items():
        if port in BRUTE_SERVICES and n >= cfg["bruteforce_attempts"]:
            svc = BRUTE_SERVICES[port]
            alerts.append(alert("high", f"Brute Force ({svc})", src, dst,
                                f"{src} made {n} connection attempts to {dst}:{port} ({svc})",
                                n, "T1110 Brute Force"))

    for src, kinds in odd_scan.items():
        for kind, n in kinds.items():
            if n >= 5:
                alerts.append(alert("medium", f"{kind} Scan", src, "-",
                                    f"{n} {kind}-flag packets from {src} (stealth scan pattern)",
                                    n, "T1046"))

    for src, hosts in icmp_hosts.items():
        if len(hosts) >= cfg["icmp_sweep_hosts"]:
            alerts.append(alert("medium", "ICMP Ping Sweep", src, f"{len(hosts)} hosts",
                                f"{src} pinged {len(hosts)} different hosts",
                                len(hosts), "T1018 Remote System Discovery"))
    for src, n in icmp_count.items():
        if n >= cfg["icmp_flood"]:
            alerts.append(alert("high", "ICMP Flood", src, "-",
                                f"{n} ICMP echo requests from {src}", n, "T1498 Network DoS"))

    for (src, dst), n in udp_count.items():
        if n >= cfg["udp_flood"]:
            alerts.append(alert("high", "UDP Flood", src, dst,
                                f"{n} UDP packets from {src} to {dst}", n, "T1498 Network DoS"))

    for ip, macs in arp_map.items():
        if len(macs) > 1:
            alerts.append(alert("critical", "ARP Spoofing", ip, "-",
                                f"IP {ip} is claimed by {len(macs)} different MAC addresses: {', '.join(sorted(macs))}",
                                len(macs), "T1557.002 ARP Cache Poisoning"))

    for src, qs in dns_long.items():
        if len(qs) >= cfg["dns_long_count"]:
            alerts.append(alert("high", "DNS Tunneling suspected", src, "DNS server",
                                f"{len(qs)} very long DNS queries (e.g. {qs[0][:60]}...)",
                                len(qs), "T1071.004 DNS"))
    for src, n in dns_entropy_hits.items():
        if n >= cfg["dns_long_count"]:
            alerts.append(alert("medium", "DGA / Random DNS names", src, "DNS server",
                                f"{n} random-looking (high entropy) subdomains",
                                n, "T1568.002 DGA"))
    for src, n in dns_total.items():
        if n >= cfg["dns_query_rate"]:
            alerts.append(alert("low", "High DNS volume", src, "DNS server",
                                f"{src} sent {n} DNS queries", n, "T1071.004"))

    for (src, dst, port), n in sus_port_hits.items():
        alerts.append(alert("medium", "Suspicious Port", src, dst,
                            f"{n} connection attempt(s) to port {port} ({SUSPICIOUS_PORTS[port]})",
                            n, "T1571 Non-Standard Port"))

    # cleartext alerts: remove duplicates and group them
    grouped = {}
    for a in cleartext:
        k = (a["type"], a["src"], a["dst"])
        if k in grouped:
            grouped[k]["count"] += 1
        else:
            grouped[k] = a
    alerts.extend(grouped.values())

    alerts.sort(key=lambda a: (SEV_ORDER[a["severity"]], -a["count"]))

    # ----------------------------- Summary -----------------------------
    duration = (last_ts - first_ts) if first_ts is not None else 0
    if per_second:
        start = min(per_second)
        span = max(per_second) - start + 1
        step = max(1, math.ceil(span / 60))
        bins = Counter()
        for sec, n in per_second.items():
            bins[(sec - start) // step] += n
        timeline = [{"t": i * step, "packets": bins.get(i, 0)}
                    for i in range(math.ceil(span / step))]
    else:
        timeline = []

    sev_count = Counter(a["severity"] for a in alerts)
    return {
        "summary": {
            "total_packets": total,
            "total_bytes": total_bytes,
            "duration_sec": round(duration, 2),
            "unique_sources": len(sent_bytes),
            "total_alerts": len(alerts),
            "severity": {k: sev_count.get(k, 0) for k in SEV_ORDER},
            "verdict": ("MALICIOUS activity detected" if sev_count["critical"] or sev_count["high"]
                        else "SUSPICIOUS activity" if alerts else "No threats detected"),
        },
        "protocols": dict(proto.most_common()),
        "top_talkers": [{"ip": ip, "bytes": b} for ip, b in sent_bytes.most_common(10)],
        "top_ports": [{"port": p, "packets": n} for p, n in dst_ports.most_common(10)],
        "timeline": timeline,
        "alerts": alerts,
    }


# ----------------------------- Helpers -----------------------------
# tcpdump's "modified/extended" PCAP (magic a1b2cd34) is readable by Wireshark but not by Scapy.
# Each record header has 8 extra bytes (ifindex, protocol, pkt_type, pad).
# Here we convert it to a standard PCAP.
KUZNETSOV_MAGICS = {b"\x34\xcd\xb2\xa1": "<", b"\xa1\xb2\xcd\x34": ">"}


def convert_modified_pcap(src_path: str, dst_path: str, endian: str) -> None:
    with open(src_path, "rb") as fin, open(dst_path, "wb") as fout:
        gh = fin.read(24)
        magic = b"\xd4\xc3\xb2\xa1" if endian == "<" else b"\xa1\xb2\xc3\xd4"
        fout.write(magic + gh[4:])
        while True:
            rh = fin.read(24)
            if len(rh) < 24:
                break
            incl_len = struct.unpack(endian + "I", rh[8:12])[0]
            data = fin.read(incl_len)
            if len(data) < incl_len:
                break  # truncated last packet
            fout.write(rh[:16])
            fout.write(data)


def check_capture_header(path: str):
    """Checks the magic bytes to tell whether the file is a real PCAP/PCAPNG."""
    size = os.path.getsize(path)
    if size == 0:
        return "The file is empty (0 bytes). The upload may be incomplete or the capture was empty."
    with open(path, "rb") as fh:
        head = fh.read(8)
    ok = (b"\xd4\xc3\xb2\xa1", b"\xa1\xb2\xc3\xd4", b"\x4d\x3c\xb2\xa1",
          b"\xa1\xb2\x3c\x4d", b"\x0a\x0d\x0d\x0a") + tuple(KUZNETSOV_MAGICS)
    if head[:4] in ok:
        return None
    if head[:2] == b"\x1f\x8b":
        return "This is a .gz compressed file. Extract it first and upload the actual .pcap."
    if head[:4] == b"PK\x03\x04":
        return "This is a .zip file. Extract it first and upload the actual .pcap."
    if head[:1] in (b"<", b"{") or head[:5].lower() in (b"<!doc", b"<html"):
        return "This is a text/HTML file (a download page may have been saved by mistake). Download the actual .pcap."
    return ("This is not a valid PCAP/PCAPNG file (bad header). The extension may have been renamed "
            "or the capture may be corrupt. Open it in Wireshark and use 'Save As' -> pcap.")


# ----------------------------- Routes -----------------------------
@app.route("/")
def dashboard():  # keep the name 'dashboard': the HTML uses url_for('dashboard')
    return render_template("dashboard.html")


@app.route("/config")
def config():
    """Default thresholds + the allowed ranges, so the Settings page is always in sync with this file."""
    return jsonify({"defaults": CFG, "meta": THRESHOLD_META})


@app.route("/health")
def health():
    return jsonify({"status": "ok", "version": APP_VERSION})


@app.route("/analyze", methods=["POST"])
def analyze():
    f = request.files.get("pcap") or request.files.get("file")
    if not f or not f.filename:
        return jsonify({"error": "No file received. Name the form field 'pcap'."}), 400

    ext = os.path.splitext(f.filename)[1].lower()
    if ext not in ALLOWED_EXT:
        return jsonify({"error": "Only .pcap / .pcapng / .cap files are allowed."}), 400

    overrides, bad = parse_thresholds(request.form.get("thresholds"))
    if bad:
        return jsonify({"error": bad}), 400

    fd, tmp_path = tempfile.mkstemp(suffix=ext)
    os.close(fd)
    try:
        f.save(tmp_path)
        problem = check_capture_header(tmp_path)
        if problem:
            return jsonify({"error": problem}), 422

        with open(tmp_path, "rb") as fh:
            endian = KUZNETSOV_MAGICS.get(fh.read(4))
        if endian:  # modified tcpdump format -> standard pcap
            std_path = tmp_path + ".std"
            try:
                convert_modified_pcap(tmp_path, std_path, endian)
                result = analyze_pcap(std_path, overrides)
            finally:
                if os.path.exists(std_path):
                    os.remove(std_path)
        else:
            result = analyze_pcap(tmp_path, overrides)

        result["filename"] = f.filename
        result["thresholds"] = {**CFG, **overrides}
        result["custom_thresholds"] = bool(overrides)
        return jsonify(result)
    except Exception as e:  # corrupt / unsupported capture
        return jsonify({"error": f"Could not parse the PCAP: {e}"}), 422
    finally:
        if os.path.exists(tmp_path):
            os.remove(tmp_path)  # nothing is kept on the server


@app.errorhandler(413)
def too_large(_):
    return jsonify({"error": "The file is larger than 200 MB."}), 413


if __name__ == "__main__":
    print(f"[*] {APP_VERSION} | http://127.0.0.1:5000/")
    app.run(host="127.0.0.1", port=5000, debug=True)