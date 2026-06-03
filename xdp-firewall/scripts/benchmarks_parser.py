import sys
import json

def main():
    if len(sys.argv) < 2:
        print("0.00")
        return

    filepath = sys.argv[1]
    
    try:
        with open(filepath, 'r') as f:
            data = json.load(f)
            
            # iperf3 stores the final total in the 'end' dictionary
            # We grab the sender's average bits_per_second
            bps = data['end']['sum_sent']['bits_per_second']
            
            # Convert to Mbps and format to 2 decimal places
            mbps = bps / 1_000_000
            print(f"{mbps:.2f}")
            
    except Exception:
        # If the file is broken, empty, or parsing fails, safely return 0
        print("0.00")

if __name__ == '__main__':
    main()