import pandas as pd
import matplotlib.pyplot as plt
import os
import sys

# Define file paths
CSV_FILE = 'benchmark/results.csv'
OUTPUT_FILE = 'benchmark/thesis_results.png'

# Ensure the results file exists before plotting
if not os.path.exists(CSV_FILE):
    print(f"Error: {CSV_FILE} not found. Please run the benchmark script first.")
    sys.exit(1)

# Load the benchmark data
df = pd.read_csv(CSV_FILE)

# Set up an academic, clean plot style
plt.style.use('ggplot')
fig, (ax1, ax2) = plt.subplots(1, 2, figsize=(12, 6))

# --- Plot 1: CPU SoftIRQ Overhead (Lower is better) ---
# Colors: Red (Baseline), Orange (iptables), Yellow (XDP Pass), Green (XDP Full)
colors = ['#e63946', '#f4a261', '#e9c46a', '#2a9d8f']
bars1 = ax1.bar(df['Scenario'], df['CPU_SoftIRQ_%'], color=colors)
ax1.set_title('CPU SoftIRQ Overhead Under SYN Flood', fontsize=12, fontweight='bold')
ax1.set_ylabel('Average SoftIRQ %', fontsize=11)
ax1.set_ylim(0, 100) # CPU percentage is bound between 0 and 100

# Add text labels on top of the bars for exact numbers
for bar in bars1:
    yval = bar.get_height()
    ax1.text(bar.get_x() + bar.get_width()/2.0, yval + 1.5, f"{yval:.1f}%", 
             ha='center', va='bottom', fontsize=10)

# --- Plot 2: Legitimate Goodput (Higher is better) ---
bars2 = ax2.bar(df['Scenario'], df['Goodput_Mbps'], color=colors)
ax2.set_title('Legitimate Goodput Under SYN Flood', fontsize=12, fontweight='bold')
ax2.set_ylabel('Throughput (Mbps)', fontsize=11)

# Dynamically set y-limit to give headroom for text labels
max_goodput = df['Goodput_Mbps'].max()
ax2.set_ylim(0, max_goodput * 1.15 if max_goodput > 0 else 10)

# Add text labels on top of the bars
for bar in bars2:
    yval = bar.get_height()
    ax2.text(bar.get_x() + bar.get_width()/2.0, yval + (max_goodput * 0.02), f"{yval:.1f}", 
             ha='center', va='bottom', fontsize=10)

# Polish the layout and save to disk
plt.tight_layout()
plt.savefig(OUTPUT_FILE, dpi=300) # 300 DPI is standard for print/thesis quality
print(f"Success! High-resolution plot saved to: {OUTPUT_FILE}")