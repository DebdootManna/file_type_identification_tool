import os
import subprocess
import sys
from pathlib import Path

def run_command(cmd):
    print(f"\n$ {cmd}")
    result = subprocess.run(cmd, shell=True, capture_output=True, text=True)
    if result.stdout:
        print(result.stdout)
    if result.stderr:
        print(result.stderr, file=sys.stderr)
    return result

def main():
    print("=== File Type Identification Tool Demonstration ===")
    
    # 1. Analyze a regular PDF
    print("\n[1] Analyzing a standard PDF file...")
    run_command("PYTHONPATH=. python3 -m src.main samples/sample.pdf")
    
    # 2. Analyze with ML and Security
    print("\n[2] Analyzing with ML and Security analysis enabled...")
    run_command("PYTHONPATH=. python3 -m src.main samples/sample.pdf --ml-analysis --security-analysis")
    
    # 3. Analyze multiple files
    print("\n[3] Analyzing multiple files in a directory...")
    run_command("PYTHONPATH=. python3 -m src.main samples/ --recursive --table-format")
    
    # 4. JSON Output
    print("\n[4] Generating JSON output...")
    run_command("PYTHONPATH=. python3 -m src.main samples/sample.png --output-format json")
    
    # 5. Security Scan (YARA)
    print("\n[5] Running a YARA scan for threats...")
    # Create a "malicious" file
    with open("malware_test.bin", "w") as f:
        f.write("This is a test file containing the word malware for YARA detection.")
    run_command("PYTHONPATH=. python3 -m src.main malware_test.bin --yara-scan --security-analysis")
    
    # Clean up
    if os.path.exists("malware_test.bin"):
        os.remove("malware_test.bin")

if __name__ == "__main__":
    main()
