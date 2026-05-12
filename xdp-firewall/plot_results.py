import pandas as pd
import matplotlib.pyplot as plt
import numpy as np
import sys
import os

def main():
    csv_file = 'benchmark/results.csv'
    
    if not os.path.exists(csv_file):
        print(f"Error: Could not find {csv_file}. Run the benchmarks first.")
        sys.exit(1)

    # 1. Load and clean the data
    df = pd.read_csv(csv_file)
    df.columns = df.columns.str.strip()

    # 2. Parse the Scenario names (e.g., 'Baseline_SYN' -> 'Baseline' and 'SYN')
    # This splits the string at the underscore.
    try:
        df[['Protection', 'Attack_Type']] = df['Scenario'].str.extract(r'([^_]+)_(.*)')
    except Exception as e:
        print("Error parsing Scenario names. Ensure they match the 'Protection_Attack' format.")
        sys.exit(1)

    # 3. Define the academic layout and colors
    protection_order = ['Baseline', 'iptables', 'XDP']
    attack_order = ['SYN', 'PoD', 'Smurf']
    
    # Red for vulnerable, Orange for legacy, Green for state-of-the-art
    colors = {'Baseline': '#e74c3c', 'iptables': '#f39c12', 'XDP': '#2ecc71'}

    # 4. Set up the figure (3 side-by-side subplots)
    fig, axes = plt.subplots(1, 3, figsize=(18, 6))
    fig.suptitle('Mitigation Efficacy Across Attack Vectors', fontsize=16, fontweight='bold', y=0.98)

    metrics = [
        ('CPU_SoftIRQ_%', 'CPU SoftIRQ (%)', axes[0]),
        ('Goodput_Mbps', 'Application Goodput (Mbps)', axes[1]),
        ('Raw_RX_Packets', 'Raw RX Packets (Millions)', axes[2])
    ]

    x = np.arange(len(attack_order))  # Label locations on X axis
    width = 0.25                      # Width of the bars

    # 5. Generate the grouped bars for each metric
    for metric_col, y_label, ax in metrics:
        multiplier = 0
        
        for protection in protection_order:
            # Filter data for this specific protection type (e.g., just 'XDP')
            subset = df[df['Protection'] == protection].set_index('Attack_Type')
            
            # Ensure the order is exactly SYN, PoD, Smurf (fills missing data with 0)
            subset = subset.reindex(attack_order, fill_value=0)
            values = subset[metric_col].values
            
            # Format the millions for the Packets chart so the Y-axis is readable
            if metric_col == 'Raw_RX_Packets':
                values = values / 1_000_000
                
            offset = width * multiplier
            rects = ax.bar(x + offset, values, width, 
                           label=protection, color=colors[protection], 
                           edgecolor='black', linewidth=1.2)
            
            multiplier += 1

        # Subplot styling
        ax.set_ylabel(y_label, fontweight='bold', fontsize=12)
        ax.set_title(y_label.split('(')[0].strip(), fontweight='bold', fontsize=14)
        ax.set_xticks(x + width, attack_order, fontsize=12)
        ax.grid(axis='y', linestyle='--', alpha=0.7)
        ax.set_axisbelow(True) # Put gridlines behind the bars

    # 6. Add a single, clean legend at the top
    handles, labels = axes[0].get_legend_handles_labels()
    fig.legend(handles, labels, loc='upper center', bbox_to_anchor=(0.5, 0.90), 
               ncol=3, fontsize=12, frameon=True, shadow=True)

    # Adjust layout to prevent overlap
    plt.tight_layout(rect=[0, 0, 1, 0.85])

    # 7. Save outputs (PDF is best for LaTeX/Thesis insertion)
    plt.savefig('benchmark/thesis_results_chart.png', dpi=300)
    plt.savefig('benchmark/thesis_results_chart.pdf')
    print("Success! Charts generated: benchmark/thesis_results_chart.png (and .pdf)")

if __name__ == '__main__':
    main()