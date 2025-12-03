import pyshark
from collections import Counter
import numpy as np

TRACE_FILE = "trace_wifi.pcapng"  # change if needed

def estimate_hops(ttl):
    """
    Rough hop-count estimator based on common initial TTL values.
    Typical initial TTLs: 64 (Linux), 128 (Windows), 255 (some routers).
    We choose the smallest standard value >= observed TTL.
    """
    if ttl is None:
        return None
    try:
        ttl = int(ttl)
    except ValueError:
        return None

    if ttl <= 0:
        return None

    if ttl <= 64:
        init = 64
    elif ttl <= 128:
        init = 128
    else:
        init = 255

    return init - ttl

def main():
    cap = pyshark.FileCapture(TRACE_FILE, only_summaries=False)

    protocol_counter = Counter()
    protocol_bytes = Counter()
    packet_lengths = []
    timestamps = []

    header_lengths = {
        "eth": [],
        "ip": [],
        "tcp": [],
        "udp": [],
        "icmp": [],
        "arp": []
    }

    tcp_options_count = 0
    tcp_total = 0
    arp_messages = Counter()
    icmp_types = Counter()
    http_requests = 0
    http_ok_responses = 0
    http_request_time = {}
    http_delays = []

    ttl_values = []
    hop_counts = []

    # For control vs data packets
    control_packets = 0
    control_bytes = 0
    data_packets = 0
    data_bytes = 0

    first_ts = None
    last_ts = None

    for pkt in cap:
        try:
            length = int(pkt.length)
            packet_lengths.append(length)
            ts = float(pkt.sniff_timestamp)
            timestamps.append(ts)

            if first_ts is None:
                first_ts = ts
            last_ts = ts

            # classify control vs data: arbitrary rule
            if length <= 100:
                control_packets += 1
                control_bytes += length
            elif length >= 1000:
                data_packets += 1
                data_bytes += length

            # Protocol detection
            layers = [layer._layer_name for layer in pkt.layers]
            proto_label = None

            if "http" in layers and hasattr(pkt, "http"):
                proto_label = "HTTP"
            elif "tcp" in layers:
                proto_label = "TCP"
            elif "udp" in layers:
                proto_label = "UDP"
            elif "icmp" in layers:
                proto_label = "ICMP"
            elif "arp" in layers:
                proto_label = "ARP"
            elif "ip" in layers or "ipv6" in layers:
                proto_label = "IP/IPv6"
            else:
                proto_label = "OTHER"

            protocol_counter[proto_label] += 1
            protocol_bytes[proto_label] += length

            # Header lengths
            if hasattr(pkt, "eth"):
                # Many captures do not expose eth.len, so just use 14 as typical
                hlen = 14
                header_lengths["eth"].append(hlen)

            ip_layer = None
            if hasattr(pkt, "ip"):
                ip_layer = pkt.ip
            elif hasattr(pkt, "ipv6"):
                ip_layer = pkt.ipv6

            if ip_layer is not None:
                # IPv4 vs IPv6 header lengths
                if hasattr(ip_layer, "hdr_len"):
                    header_lengths["ip"].append(int(ip_layer.hdr_len))
                elif hasattr(ip_layer, "ihl"):
                    header_lengths["ip"].append(int(ip_layer.ihl) * 4)
                else:
                    # fallback: 20 for IPv4, 40 for IPv6 (approx)
                    if hasattr(pkt, "ip"):
                        header_lengths["ip"].append(20)
                    else:
                        header_lengths["ip"].append(40)

                # TTL / Hop Limit
                ttl = None
                if hasattr(ip_layer, "ttl"):
                    ttl = ip_layer.ttl
                elif hasattr(ip_layer, "hlim"):
                    ttl = ip_layer.hlim  # IPv6 hop limit

                if ttl is not None:
                    ttl_values.append(int(ttl))
                    hops = estimate_hops(ttl)
                    if hops is not None and hops >= 0:
                        hop_counts.append(hops)

            if hasattr(pkt, "tcp"):
                tcp_total += 1
                tcp_layer = pkt.tcp

                # TCP header length
                if hasattr(tcp_layer, "hdr_len"):
                    thl = int(tcp_layer.hdr_len)
                elif hasattr(tcp_layer, "data_offset"):
                    thl = int(tcp_layer.data_offset) * 4
                else:
                    thl = 20
                header_lengths["tcp"].append(thl)

                if thl > 20:
                    tcp_options_count += 1

            if hasattr(pkt, "udp"):
                header_lengths["udp"].append(8)

            if hasattr(pkt, "icmp"):
                header_lengths["icmp"].append(8)
                if hasattr(pkt.icmp, "type"):
                    icmp_types[pkt.icmp.type] += 1

            if hasattr(pkt, "arp"):
                header_lengths["arp"].append(28)
                if hasattr(pkt.arp, "opcode"):
                    arp_messages[pkt.arp.opcode] += 1

            # HTTP delay mapping
            if "http" in layers and hasattr(pkt, "http") and hasattr(pkt, "tcp") and ip_layer is not None:
                key = (ip_layer.src, ip_layer.dst, pkt.tcp.stream)
                http_layer = pkt.http
                if hasattr(http_layer, "request_method"):
                    http_requests += 1
                    http_request_time[key] = ts
                elif hasattr(http_layer, "response_code"):
                    if key in http_request_time:
                        delay = ts - http_request_time[key]
                        http_delays.append(delay)
                    if http_layer.response_code == "200":
                        http_ok_responses += 1

        except Exception:
            continue

    cap.close()

    total_packets = len(packet_lengths)
    total_bytes = sum(packet_lengths)

    print("=== Basic Summary ===")
    print(f"Total packets: {total_packets}")
    print(f"Total bytes: {total_bytes}")
    if first_ts is not None and last_ts is not None:
        duration = last_ts - first_ts
        print(f"Capture duration: {duration:.3f} seconds")
        if duration > 0:
            avg_bps = (total_bytes * 8) / duration
            avg_mbps = avg_bps / 1e6
            print(f"Average throughput: {avg_mbps:.3f} Mbps")
    else:
        duration = None

    if packet_lengths:
        print("\n=== Packet Length Stats ===")
        arr = np.array(packet_lengths)
        print(f"Min length: {arr.min()} bytes")
        print(f"Max length: {arr.max()} bytes")
        print(f"Mean length: {arr.mean():.2f} bytes")
        print(f"Median length: {np.median(arr):.2f} bytes")
        print(f"Std dev: {arr.std():.2f} bytes")

    print("\n=== Protocol Usage (by packets) ===")
    for proto, count in protocol_counter.most_common():
        pct = (count / total_packets) * 100 if total_packets else 0
        print(f"{proto}: {count} packets ({pct:.2f}%)")

    print("\n=== Protocol Usage (by bytes) ===")
    for proto, bcount in protocol_bytes.most_common():
        pct = (bcount / total_bytes) * 100 if total_bytes else 0
        print(f"{proto}: {bcount} bytes ({pct:.2f}%)")

    print("\n=== Packet Length Distribution (rough bins) ===")
    bins = [(0, 100), (100, 300), (300, 600), (600, 1000), (1000, 1500)]
    for low, high in bins:
        cnt = sum(1 for L in packet_lengths if low < L <= high)
        pct = (cnt / total_packets) * 100 if total_packets else 0
        print(f"{low}-{high} bytes: {cnt} packets ({pct:.2f}%)")

    print("\n=== Header Lengths (avg, per protocol) ===")
    for name, arr in header_lengths.items():
        if arr:
            avg_len = sum(arr) / len(arr)
            print(f"{name.upper()}: avg header length = {avg_len:.2f} bytes, samples = {len(arr)}")

    if tcp_total:
        print(f"\nTCP with options: {tcp_options_count}/{tcp_total} "
              f"({(tcp_options_count/tcp_total)*100:.2f}%)")

    print("\n=== ICMP Message Types ===")
    if not icmp_types:
        print("No ICMP packets captured.")
    else:
        for t, c in icmp_types.items():
            print(f"Type {t}: {c} packets")

    print("\n=== ARP Messages ===")
    if not arp_messages:
        print("No ARP packets captured.")
    else:
        for opcode, c in arp_messages.items():
            print(f"Opcode {opcode}: {c} packets (1=request, 2=reply)")

    print("\n=== HTTP Performance ===")
    print(f"HTTP requests: {http_requests}")
    print(f"HTTP 200 OK responses: {http_ok_responses}")
    if http_delays:
        http_arr = np.array(http_delays)
        print(f"Avg HTTP delay: {http_arr.mean():.3f} s")
        print(f"Median HTTP delay: {np.median(http_arr):.3f} s")
        print(f"90th percentile delay: {np.percentile(http_arr, 90):.3f} s")

    print("\n=== TTL / Hop Count Analysis ===")
    if ttl_values:
        ttl_arr = np.array(ttl_values)
        print(f"TTL min: {ttl_arr.min()}, max: {ttl_arr.max()}, mean: {ttl_arr.mean():.2f}")
    else:
        print("No TTL values collected (no IP/IPv6 layer decoded).")

    if hop_counts:
        hops_arr = np.array(hop_counts)
        print(f"Hop count min: {hops_arr.min()}, max: {hops_arr.max()}, mean: {hops_arr.mean():.2f}")
        print("Hop count distribution (0–5, 6–10, 11–15, 16+):")
        ranges = [(0,5),(6,10),(11,15),(16,100)]
        for low, high in ranges:
            cnt = sum(1 for h in hop_counts if low <= h <= high)
            pct = (cnt / len(hop_counts)) * 100
            print(f"{low}-{high}: {cnt} packets ({pct:.2f}%)")
    else:
        print("No hop counts estimated.")

    print("\n=== Control vs Data Packets (simple size-based classification) ===")
    if total_packets > 0:
        print(f"Control packets (<=100B): {control_packets} "
              f"({(control_packets/total_packets)*100:.2f}%), bytes={control_bytes}")
        print(f"Data packets (>=1000B): {data_packets} "
              f"({(data_packets/total_packets)*100:.2f}%), bytes={data_bytes}")

    if duration and duration > 0:
        # Inter-arrival times
        ts_arr = np.array(sorted(timestamps))
        if len(ts_arr) > 1:
            diffs = np.diff(ts_arr)
            print("\n=== Inter-arrival Time Stats (seconds) ===")
            print(f"Mean: {diffs.mean():.6f}")
            print(f"Median: {np.median(diffs):.6f}")
            print(f"90th percentile: {np.percentile(diffs, 90):.6f}")
            print(f"Min: {diffs.min():.6f}, Max: {diffs.max():.3f}")

if __name__ == "__main__":
    main()
