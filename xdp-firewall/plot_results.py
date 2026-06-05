import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import glob

def main():
    # 1. Find and combine all CSV files
    csv_files = glob.glob("benchmark/results_*.csv")
    
    if not csv_files:
        print("Error: No CSV files found matching 'benchmark/results_*.csv'")
        return

    print(f"Found {len(csv_files)} result files. Combining data...")

    df_list = []
    for file in csv_files:
        df = pd.read_csv(file)
        df_list.append(df)
        
    data = pd.concat(df_list, ignore_index=True)

    # 2. Parse the 'Scenario' column
    data[['Mitigation', 'Attack']] = data['Scenario'].str.split('_', n=1, expand=True)

    # Enforce logical ordering and colors
    mitigation_order = ['Baseline', 'iptables', 'XDP']
    attack_order = ['SYN', 'Smurf', 'PoD']
    custom_palette = ['#e74c3c', '#f1c40f', '#2ecc71'] # Red, Yellow, Green

    sns.set_theme(style="whitegrid")

    # ==========================================
    # IMAGE 1: CPU SoftIRQ
    # ==========================================
    plt.figure(figsize=(8, 6))
    sns.barplot(
        data=data, x='Attack', y='CPU_SoftIRQ_%', 
        hue='Mitigation', hue_order=mitigation_order, order=attack_order, 
        palette=custom_palette
    )
    plt.title('CPU SoftIRQ Usage (%)', fontsize=14, fontweight='bold')
    plt.ylabel('SoftIRQ %')
    plt.xlabel('Attack Vector')
    plt.legend(title='Defense Layer', loc='upper right')
    
    plt.tight_layout()
    plt.savefig("benchmark/benchmark_cpu_softirq.png", dpi=300, bbox_inches='tight')
    plt.close() # Close the figure so the next one starts completely fresh
    print("Saved: benchmark/benchmark_cpu_softirq.png")

    # ==========================================
    # IMAGE 2: Client Goodput
    # ==========================================
    plt.figure(figsize=(8, 6))
    sns.barplot(
        data=data, x='Attack', y='Goodput_Mbps', 
        hue='Mitigation', hue_order=mitigation_order, order=attack_order, 
        palette=custom_palette
    )
    plt.title('Legitimate Client Goodput (Mbps)', fontsize=14, fontweight='bold')
    plt.ylabel('Goodput (Mbps)')
    plt.xlabel('Attack Vector')
    
    # Add theoretical max line
    plt.axhline(10.0, ls='--', color='gray', alpha=0.7, label='Max (10 Mbps)')
    plt.legend(loc='lower right')
    
    plt.tight_layout()
    plt.savefig("benchmark/benchmark_goodput.png", dpi=300, bbox_inches='tight')
    plt.close()
    print("Saved: benchmark/benchmark_goodput.png")

    # ==========================================
    # IMAGE 3: Raw RX Packets
    # ==========================================
    plt.figure(figsize=(8, 6))
    ax = sns.barplot(
        data=data, x='Attack', y='Raw_RX_Bytes', 
        hue='Mitigation', hue_order=mitigation_order, order=attack_order, 
        palette=custom_palette
    )
    plt.title('Raw Flooding Traffic Ingested by Network Stack', fontsize=14, fontweight='bold')
    plt.ylabel('Packet Count')
    plt.xlabel('Attack Vector')
    
    # Format Y-axis to show millions cleanly (e.g., 2.5M)
    ax.yaxis.set_major_formatter(plt.FuncFormatter(lambda x, loc: f"{x/1e6:.1f}M" if x >= 1e6 else f"{x:,.0f}"))
    plt.legend(title='Defense Layer', loc='upper right')

    plt.tight_layout()
    plt.savefig("benchmark/benchmark_raw_packets.png", dpi=300, bbox_inches='tight')
    plt.close()
    print("Saved: benchmark/benchmark_raw_packets.png")

    print("All plots generated successfully!")

if __name__ == "__main__":
    main()