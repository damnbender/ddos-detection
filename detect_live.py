import pandas as pd
import numpy as np
from scipy.stats import entropy
from collections import Counter, defaultdict
import joblib
import time
import sys
import os

def calculate_entropy(series):
    """Calculate Shannon entropy of a series."""
    if len(series) == 0:
        return 0
    counts = Counter(series)
    total = sum(counts.values())
    probs = [c / total for c in counts.values()]
    return entropy(probs, base=2)

def extract_window_features(connections, window_seconds=10):
    """Extract features from a list of connection dictionaries."""
    if not connections:
        return None

    n = len(connections)

    # Build series from connection list
    orig_bytes = [c['orig_bytes'] for c in connections]
    resp_bytes = [c['resp_bytes'] for c in connections]
    orig_pkts = [c['orig_pkts'] for c in connections]
    resp_pkts = [c['resp_pkts'] for c in connections]
    durations = [c['duration'] for c in connections]
    src_ips = [c['id_orig_h'] for c in connections]
    dst_ips = [c['id_resp_h'] for c in connections]
    src_ports = [c['id_orig_p'] for c in connections]
    dst_ports = [c['id_resp_p'] for c in connections]
    protos = [c['proto'] for c in connections]
    conn_states = [c['conn_state'] for c in connections]

    total_orig = sum(orig_bytes)
    total_resp = sum(resp_bytes)

    features = {
        # Volume features
        'total_connections': n,
        'conn_rate': n / window_seconds,

        # Byte features
        'total_orig_bytes': total_orig,
        'total_resp_bytes': total_resp,
        'avg_orig_bytes': np.mean(orig_bytes),
        'avg_resp_bytes': np.mean(resp_bytes),

        # Packet features
        'total_orig_pkts': sum(orig_pkts),
        'total_resp_pkts': sum(resp_pkts),

        # Distribution features
        'unique_src_ips': len(set(src_ips)),
        'unique_dst_ips': len(set(dst_ips)),
        'unique_dst_ports': len(set(dst_ports)),
        'unique_src_ports': len(set(src_ports)),

        # Entropy features
        'src_ip_entropy': calculate_entropy(src_ips),
        'dst_port_entropy': calculate_entropy(dst_ports),
        'src_port_entropy': calculate_entropy(src_ports),

        # Protocol ratios
        'tcp_ratio': protos.count('tcp') / n if n > 0 else 0,
        'udp_ratio': protos.count('udp') / n if n > 0 else 0,
        'icmp_ratio': protos.count('icmp') / n if n > 0 else 0,

        # Connection state features
        's0_ratio': conn_states.count('S0') / n if n > 0 else 0,
        'sf_ratio': conn_states.count('SF') / n if n > 0 else 0,
        'rej_ratio': conn_states.count('REJ') / n if n > 0 else 0,
        'rsto_ratio': conn_states.count('RSTO') / n if n > 0 else 0,
        'sh_ratio': conn_states.count('SH') / n if n > 0 else 0,

        # Duration features
        'avg_duration': np.mean(durations),
        'std_duration': np.std(durations) if n > 1 else 0,
        'max_duration': max(durations),
        'min_duration': min(durations),

        # Bytes ratio
        'bytes_ratio': total_resp / max(total_orig, 1),
    }

    return features

def parse_conn_line(line):
    """Parse a single line from Zeek conn.log."""
    if line.startswith('#') or line.strip() == '':
        return None

    fields = line.strip().split('\t')
    if len(fields) < 21:
        return None

    try:
        conn = {
            'ts': float(fields[0]),
            'uid': fields[1],
            'id_orig_h': fields[2],
            'id_orig_p': int(fields[3]) if fields[3] != '-' else 0,
            'id_resp_h': fields[4],
            'id_resp_p': int(fields[5]) if fields[5] != '-' else 0,
            'proto': fields[6],
            'service': fields[7],
            'duration': float(fields[8]) if fields[8] != '-' else 0,
            'orig_bytes': int(fields[9]) if fields[9] != '-' else 0,
            'resp_bytes': int(fields[10]) if fields[10] != '-' else 0,
            'conn_state': fields[11],
            'orig_pkts': int(fields[16]) if fields[16] != '-' else 0,
            'resp_pkts': int(fields[18]) if fields[18] != '-' else 0,
        }
        return conn
    except (ValueError, IndexError):
        return None

def monitor_live(conn_log_path, model, scaler, feature_cols, window_seconds=10):
    """Monitor Zeek conn.log in real time."""
    print("=" * 60)
    print("  DDoS DETECTION SYSTEM - LIVE MONITORING")
    print("=" * 60)
    print(f"  Monitoring: {conn_log_path}")
    print(f"  Window size: {window_seconds} seconds")
    print(f"  Press Ctrl+C to stop")
    print("=" * 60)
    print()

    connections = []
    window_start = None
    window_count = 0

    # Open and follow the file (like tail -f)
    with open(conn_log_path, 'r') as f:
        # Go to end of file
        f.seek(0, 2)

        while True:
            line = f.readline()

            if not line:
                # No new line, check if we need to evaluate current window
                if window_start and connections:
                    current_time = time.time()
                    if current_time - window_start >= window_seconds:
                        evaluate_window(connections, model, scaler,
                                       feature_cols, window_count,
                                       window_seconds)
                        window_count += 1
                        connections = []
                        window_start = current_time

                time.sleep(0.1)
                continue

            conn = parse_conn_line(line)
            if conn is None:
                continue

            if window_start is None:
                window_start = time.time()

            connections.append(conn)

            # Check if window has elapsed
            current_time = time.time()
            if current_time - window_start >= window_seconds:
                evaluate_window(connections, model, scaler,
                               feature_cols, window_count,
                               window_seconds)
                window_count += 1
                connections = []
                window_start = current_time

def evaluate_window(connections, model, scaler, feature_cols, window_id,
                    window_seconds):
    """Evaluate a window of connections."""
    if not connections:
        return

    features = extract_window_features(connections, window_seconds)
    if features is None:
        return

    # Create DataFrame with correct column order
    df = pd.DataFrame([features])
    df = df[feature_cols]
    df = df.replace([np.inf, -np.inf], np.nan).fillna(0)

    # Scale and predict
    X_scaled = scaler.transform(df)
    prediction = model.predict(X_scaled)[0]
    probability = model.predict_proba(X_scaled)[0]

    # Get timestamp
    timestamp = time.strftime('%Y-%m-%d %H:%M:%S')

    # Display result
    if prediction == 1:
        confidence = probability[1] * 100
        print(f"[{timestamp}] *** ALERT: DDoS DETECTED ***")
        print(f"  Confidence: {confidence:.1f}%")
        print(f"  Connections: {features['total_connections']}")
        print(f"  Conn Rate: {features['conn_rate']:.1f}/sec")
        print(f"  Unique Sources: {features['unique_src_ips']}")
        print(f"  RSTO Ratio: {features['rsto_ratio']:.2f}")
        print(f"  S0 Ratio: {features['s0_ratio']:.2f}")
        print(f"  SF Ratio: {features['sf_ratio']:.2f}")
        print()
    else:
        confidence = probability[0] * 100
        print(f"[{timestamp}]  NORMAL - "
              f"Conns: {features['total_connections']}, "
              f"Rate: {features['conn_rate']:.1f}/sec, "
              f"Confidence: {confidence:.1f}%")

def main():
    # Check for model files
    if not os.path.exists('ddos_model.pkl'):
        print("ERROR: ddos_model.pkl not found!")
        print("Run train_model.py first.")
        sys.exit(1)

    # Load model and scaler
    print("Loading model...")
    model = joblib.load('ddos_model.pkl')
    scaler = joblib.load('scaler.pkl')
    feature_cols = joblib.load('feature_cols.pkl')
    print("Model loaded successfully!")

    # Default conn.log path
    conn_log_path = 'conn.log'

    # Allow custom path as argument
    if len(sys.argv) > 1:
        conn_log_path = sys.argv[1]

    if not os.path.exists(conn_log_path):
        print(f"Waiting for {conn_log_path} to appear...")
        while not os.path.exists(conn_log_path):
            time.sleep(1)

    try:
        monitor_live(conn_log_path, model, scaler, feature_cols)
    except KeyboardInterrupt:
        print("\n\nMonitoring stopped.")

if __name__ == '__main__':
    main()
