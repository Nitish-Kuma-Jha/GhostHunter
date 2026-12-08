import argparse
from security_engine import generate_demo_logs

parser = argparse.ArgumentParser(description="Generate synthetic security event logs.")
parser.add_argument("--rows", type=int, default=10000)
parser.add_argument("--output", default="data/demo_security_logs.csv")
args = parser.parse_args()
df = generate_demo_logs(args.rows)
df.to_csv(args.output, index=False)
print(f"Wrote {len(df):,} synthetic events to {args.output}")
