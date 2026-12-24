# IOCLens

I wrote this up as a threat-hunting practice project. It extracts IP addresses, domains and SHA-256 hashes from a threat report (including defanged ones), ignores private IPs, and finds matches in a log file.

## Run

    python ioclens.py samples/report.txt samples/network.log

## Limitations

Sample data is made up. Only a few domain endings are recognised, and a match still needs an analyst to confirm it.


## Triage across logs

    python triage.py samples/report.txt samples/network.log
    python -m unittest tests.test_triage

Ranks internal hosts by the distinct indicators they touched and writes `findings.csv`. It takes the first private IP on a line as the host, and the score weights are hand-picked.
