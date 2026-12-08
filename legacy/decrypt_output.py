import argparse
from security_engine import decrypt_file

parser = argparse.ArgumentParser(description="Decrypt a Fernet-protected analysis CSV.")
parser.add_argument("--input", default="output/security_analysis.csv.fernet")
parser.add_argument("--output", default="output/security_analysis_decrypted.csv")
parser.add_argument("--key", default="output/fernet.key")
args = parser.parse_args()
decrypt_file(args.input, args.output, args.key)
print(f"Decrypted file written to {args.output}")
