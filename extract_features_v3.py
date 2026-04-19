import pandas as pd
import numpy as np
from scipy.stats import entropy
from collections import Counter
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

def read_zeek_conn_log(filepath):
    """Read a Zeek conn.log file into a DataFrame."""
    columns = [
        'ts', 'uid', 'id_orig_h', 'id_orig_p', 'id_resp_h', 'id_resp_p',
        'proto', 'service', 'duration', 'orig_bytes', 'resp_bytes',
        'conn_state', 'local_orig', 'local_resp', 'missed_bytes',
        'history', 'orig_pkts', 'orig_ip_bytes', 'resp_pkts',
        'resp_ip_bytes', 'tunnel_parents', 'ip_proto'
    ]

    df = pd.read_csv(filepath, sep='\t', comment='#', header=None,
                     names=columns, na_values=['-', '(empty)'],
                     low_memory=False)

    df['ts'] = pd.to_numeric(df['ts'], errors='coerce')
    df['duration'] = pd.to_numeric(df['duration'], errors='coerce').fillna(0)
    df['orig_bytes'] = pd.to_numeric(df['orig_bytes'], errors='coerce').fillna(0)
    df['resp_bytes'] = pd.to_numeric(df['resp_bytes'], errors='coerce').fillna(0)
    df['orig_pkts'] = pd.to_numeric(df['orig_pkts'], errors='coerce').fillna(0)
    df['resp_pkts'] = pd.to_numeric(df['resp_pkts'], errors='coerce').fillna(0)
    df['orig_ip_bytes'] = pd.to_numeric(df['orig_ip_bytes'], errors='coerce').fillna(0)
    df['resp_ip_bytes'] = pd.to_numeric(df['resp_ip_bytes'], errors='coerce').fillna(0)
    df['id_orig_p'] = pd.to_numeric(df['id_orig_p'], errors='coerce').fillna(0)
    df['id_resp_p'] = pd.to_numeric(df['id_resp_p'], errors='coerce').fillna(0)

    df = df.dropna(subset=['ts'])
    return df

def extract_features(df, window_seconds=5):
    """Extract features from connection records over time windows."""
    if len(df) == 0:
        return pd.DataFrame()

    min_ts = df['ts'].min()
    df['window'] = ((df['ts'] - min_ts) // window_seconds).astype(int)

    features_list = []

    for window_id, group in df.groupby('window'):
        n = len(group)
        features = {
            'window_id': window_id,
            'timestamp': group['ts'].min(),

            # Volume features
            'total_connections': n,
            'conn_rate': n / window_seconds,

            # Byte features
            'total_orig_bytes': group['orig_bytes'].sum(),
            'total_resp_bytes': group['resp_bytes'].sum(),
            'avg_orig_bytes': group['orig_bytes'].mean(),
            'avg_resp_bytes': group['resp_bytes'].mean(),

            # Packet features
            'total_orig_pkts': group['orig_pkts'].sum(),
            'total_resp_pkts': group['resp_pkts'].sum(),

            # Distribution features
            'unique_src_ips': group['id_orig_h'].nunique(),
            'unique_dst_ips': group['id_resp_h'].nunique(),
            'unique_dst_ports': group['id_resp_p'].nunique(),
            'unique_src_ports': group['id_orig_p'].nunique(),

            # Entropy features
            'src_ip_entropy': calculate_entropy(group['id_orig_h']),
            'dst_port_entropy': calculate_entropy(group['id_resp_p']),
            'src_port_entropy': calculate_entropy(group['id_orig_p']),

            # Protocol ratios
            'tcp_ratio': (group['proto'] == 'tcp').mean() if n > 0 else 0,
            'udp_ratio': (group['proto'] == 'udp').mean() if n > 0 else 0,
            'icmp_ratio': (group['proto'] == 'icmp').mean() if n > 0 else 0,

            # Connection state features
            's0_ratio': (group['conn_state'] == 'S0').mean() if n > 0 else 0,
            'sf_ratio': (group['conn_state'] == 'SF').mean() if n > 0 else 0,
            'rej_ratio': (group['conn_state'] == 'REJ').mean() if n > 0 else 0,
            'rsto_ratio': (group['conn_state'] == 'RSTO').mean() if n > 0 else 0,
            'sh_ratio': (group['conn_state'] == 'SH').mean() if n > 0 else 0,

            # Duration features
            'avg_duration': group['duration'].mean(),
            'std_duration': group['duration'].std() if n > 1 else 0,
            'max_duration': group['duration'].max(),
            'min_duration': group['duration'].min(),

            # Bytes ratio
            'bytes_ratio': (group['resp_bytes'].sum() /
                          max(group['orig_bytes'].sum(), 1)),
        }
        features_list.append(features)

    return pd.DataFrame(features_list)

def main():
    # All normal traffic logs
    normal_logs = [
        'conn_normal.log',
        'conn_normal_v2.log',
        'conn_normal_v3.log',
    ]

    # All attack traffic logs
    attack_logs = [
        'conn_attack.log',
        'conn_attack_syn_v2.log',
        'conn_attack_slowsyn.log',
        'conn_attack_multiport.log',
        'conn_attack_largepkt.log',
        'conn_attack_randsrc.log',
        'conn_attack_randsrc_v2.log',
        'conn_attack_udp.log',
        'conn_attack_icmp.log',
    ]

    # Read all normal logs
    print("Reading normal traffic logs...")
    normal_dfs = []
    for log in normal_logs:
        if os.path.exists(log):
            df = read_zeek_conn_log(log)
            print(f"  {log}: {len(df)} connections")
            normal_dfs.append(df)
        else:
            print(f"  WARNING: {log} not found, skipping")

    # Read all attack logs
    print("\nReading attack traffic logs...")
    attack_dfs = []
    for log in attack_logs:
        if os.path.exists(log):
            df = read_zeek_conn_log(log)
            print(f"  {log}: {len(df)} connections")
            attack_dfs.append(df)
        else:
            print(f"  WARNING: {log} not found, skipping")

    # Extract features from normal traffic
    print("\nExtracting features from normal traffic...")
    all_normal_features = []
    for df in normal_dfs:
        features = extract_features(df, window_seconds=5)
        all_normal_features.append(features)
    features_normal = pd.concat(all_normal_features, ignore_index=True)
    features_normal['label'] = 0
    print(f"  Created {len(features_normal)} normal windows")

    # Extract features from attack traffic
    print("Extracting features from attack traffic...")
    all_attack_features = []
    for df in attack_dfs:
        features = extract_features(df, window_seconds=5)
        all_attack_features.append(features)
    features_attack = pd.concat(all_attack_features, ignore_index=True)
    features_attack['label'] = 1
    print(f"  Created {len(features_attack)} attack windows")

    # Combine and save
    combined = pd.concat([features_normal, features_attack], ignore_index=True)
    combined = combined.drop(columns=['window_id', 'timestamp'])

    output_file = 'training_data.csv'
    combined.to_csv(output_file, index=False)
    print(f"\nSaved {len(combined)} total windows to {output_file}")
    print(f"  Normal windows: {len(features_normal)}")
    print(f"  Attack windows: {len(features_attack)}")
    print(f"\nFeatures per window: {len(combined.columns) - 1}")

if __name__ == '__main__':
    main()
