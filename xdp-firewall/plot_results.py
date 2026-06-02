import pandas as pd
import matplotlib.pyplot as plt
import seaborn as sns
import glob
import os

def main():
    # 1. Find all 9 CSV files matching the pattern
    # Adjust the path if your files are in a specific directory like 'benchmark/'
    csv_files = glob.glob("benchmark/results_*.csv")
    
    if not csv_files:
        print("Error: No CSV files found matching 'results_*.csv'")
        return

    print(f"Found {len(csv_files)} result files. Combining data...")

    # 2. Read and combine all CSVs
    df_list = []
    for file in csv_files:
        df = pd.read_csv(file)
        df_list.append(df)
        
    # Concatenate all individual dataframes into one master dataframe
    data = pd.concat(df_list, ignore_index=True)

    # 3. Parse the 'Scenario' column into 'Mitigation' and 'Attack'
    # E.g., 'XDP_SYN' splits into 'XDP' and 'SYN'
    data[['Mitigation', 'Attack']] = data['Scenario'].str.split('_', n=1, expand=True)

    # Enforce a logical order for the categorical plots
    mitigation_order = ['Baseline', 'iptables', 'XDP']
    attack_order = ['SYN', 'Smurf', 'PoD']

    # 4. Set up the plotting style
    sns.set_theme(style="whitegrid")
    
    # Create a figure with 3 subplots side-by-side (1 row, 3 columns)
    fig, axes = plt.subplots(1, 3, figsize=(18, 6))
    fig.suptitle('DDoS Mitigation Performance: Baseline vs iptables vs XDP', fontsize=16, fontweight='bold', y=1.05)

    # --- PLOT 1: CPU SoftIRQ ---
    sns.barplot(
        data=data, x='Attack', y='CPU_SoftIRQ_%', 
        hue='Mitigation', hue_order=mitigation_order, order=attack_order, 
        ax=axes[0], palette=['#e74c3c', '#f1c40f', '#2ecc71'] # Red, Yellow, Green
    )
    axes[0].set_title('CPU SoftIRQ Usage (%)', fontsize=14)
    axes[0].set_ylabel('SoftIRQ %')
    axes[0].set_xlabel('Attack Vector')

    # --- PLOT 2: Client Goodput ---
    sns.barplot(
        data=data, x='Attack', y='Goodput_Mbps', 
        hue='Mitigation', hue_order=mitigation_order, order=attack_order, 
        ax=axes[1], palette=['#e74c3c', '#f1c40f', '#2ecc71']
    )
    axes[1].set_title('Legitimate Client Goodput (Mbps)', fontsize=14)
    axes[1].set_ylabel('Goodput (Mbps)')
    axes[1].set_xlabel('Attack Vector')
    
    # Add a dashed line showing the 10 Mbps theoretical max
    axes[1].axhline(10.0, ls='--', color='gray', alpha=0.7, label='Theoretical Max (10 Mbps)')
    
    # --- PLOT 3: Raw RX Packets ---
    sns.barplot(
        data=data, x='Attack', y='Raw_RX_Packets', 
        hue='Mitigation', hue_order=mitigation_order, order=attack_order, 
        ax=axes[2], palette=['#e74c3c', '#f1c40f', '#2ecc71']
    )
    axes[2].set_title('Raw Packets Ingested by Network Stack', fontsize=14)
    axes[2].set_ylabel('Packet Count')
    axes[2].set_xlabel('Attack Vector')
    
    # Format Y-axis to show millions cleanly (e.g., 2.5M instead of 2500000)
    axes[2].yaxis.set_major_formatter(plt.FuncFormatter(lambda x, loc: f"{x/1e6:.1f}M" if x >= 1e6 else f"{x:,.0f}"))

    # Cleanup legends (only need one primary legend, but keeping them separate can be fine. Let's tidy it up)
    axes[0].get_legend().remove()
    axes[1].legend(loc='lower right') # Includes the theoretical max line
    axes[2].legend(title='Defense Layer', loc='upper right')

    # 5. Save and display
    plt.tight_layout()
    output_filename = "benchmark/benchmark_results_combined.png"
    plt.savefig(output_filename, dpi=300, bbox_inches='tight')
    print(f"Successfully generated plot: {output_filename}")
    plt.show()

if __name__ == "__main__":
    main()