# fim-checker

Zero-dependency Python CLI tool for SHA-256 file integrity baselining and config-drift verification.

## Usage

\\powershell
python fim_checker.py baseline --target tests\fixtures\sample_dir --manifest samples\baseline.json
python fim_checker.py verify --target tests\fixtures\sample_dir --manifest samples\baseline.json --output-json samples\drift_report.json --output-csv samples\drift_report.csv --no-color
\\n
## Testing

\\powershell
python -m unittest discover -s tests -t . -v
\\n